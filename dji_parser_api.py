#!/usr/bin/env python3
"""
DJI Flight Log Parser - API Service with Binary Parser Support

Combines Laravel-compatible endpoints with dji-log binary parser for encrypted logs.
"""

import os
import json
import re
import struct
import logging
import hashlib
import subprocess
import tempfile
from datetime import datetime
from typing import List, Dict, Any, Optional

from flask import Flask, request, jsonify, render_template_string
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Configuration
HOST = os.getenv('DJI_PARSER_HOST', '0.0.0.0')
PORT = int(os.getenv('DJI_PARSER_PORT', '5000'))
MAX_FILE_SIZE = int(os.getenv('DJI_PARSER_MAX_FILE_SIZE', '52428800'))  # 50MB
DJI_API_KEY = os.getenv('DJI_API_KEY', '23d712503c311e4839dcdfbc96b76e8')

# Create Flask app
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Allowed file extensions
ALLOWED_EXTENSIONS = {'txt', 'csv'}

def allowed_file(filename: str) -> bool:
    """Check if file extension is allowed."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

class DjiLogParser:
    """DJI flight log parser with dji-log binary support."""
    
    def __init__(self, file_data: bytes, filename: str):
        self.file_data = file_data
        self.filename = filename
        self.file_hash = hashlib.sha256(file_data).hexdigest()
    
    def parse(self) -> List[Dict[str, Any]]:
        """Parse the log file and return flight records."""
        logger.info(f"Parsing file: {self.filename} (size: {len(self.file_data)} bytes)")
        
        # Try dji-log binary first (supports all versions + encrypted with API key)
        flights = self.parse_with_dji_binary()
        
        if flights:
            logger.info(f"Extracted {len(flights)} flights using dji-log binary")
            return flights
        
        # Fallback to basic binary scanning
        logger.info("Falling back to basic binary parsing")
        flights = self.parse_binary_fallback(self.file_data)
        
        logger.info(f"Extracted {len(flights)} flights from file")
        return flights
    
    def parse_with_dji_binary(self) -> Optional[List[Dict[str, Any]]]:
        """Parse using dji-log binary CLI tool."""
        try:
            # Write to temp file
            with tempfile.NamedTemporaryFile(delete=False, suffix='.txt', mode='wb') as tmp_file:
                tmp_file.write(self.file_data)
                tmp_path = tmp_file.name
            
            try:
                # Create temp output file for JSON 
                with tempfile.NamedTemporaryFile(delete=False, suffix='.json', mode='w') as json_file:
                    json_path = json_file.name
                
                try:
                    # Build command - dji-log v0.5.7 syntax
                    # dji-log <INPUT_FILE> --output <JSON_OUTPUT> --api-key <KEY>
                    cmd = ['dji-log', tmp_path, '--output', json_path]
                    
                    # Add API key if available
                    if DJI_API_KEY:
                        cmd.extend(['--api-key', DJI_API_KEY])
                        logger.info("Using DJI API key for encrypted logs")
                    
                    # Run dji-log binary
                    result = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        timeout=60
                    )
                    
                    if result.returncode == 0:
                        logger.info("✅ dji-log binary succeeded")
                        
                        # Read the JSON output file
                        with open(json_path, 'r') as f:
                            data = json.load(f)
                        
                        # Log what we got
                        if isinstance(data, dict):
                            record_count = data.get('record_count', len(data.get('frames', [])))
                        elif isinstance(data, list):
                            record_count = len(data)
                        else:
                            record_count = 0
                            
                        logger.info(f"Extracted {record_count} records from DJI log")
                        
                        # Convert to our format
                        flights = self.convert_dji_binary_output(data)
                        return flights
                    else:
                        logger.warning(f"dji-log binary failed (exit {result.returncode}): {result.stderr}")
                        return None
                        
                finally:
                    # Clean up JSON output file
                    if os.path.exists(json_path):
                        os.unlink(json_path)
                    
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                    
        except FileNotFoundError:
            logger.info("dji-log binary not found - using fallback")
            return None
        except subprocess.TimeoutExpired:
            logger.warning("dji-log binary timed out")
            return None
        except Exception as e:
            logger.error(f"dji-log binary error: {e}")
            return None
    
    def convert_dji_binary_output(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Convert dji-log output to Laravel-compatible format."""
        try:
            # dji-log outputs a 'frames' array with telemetry data
            frames = data.get('frames', [])
            
            if not frames:
                logger.warning("No frames in dji-log output")
                return None
            
            logger.info(f"Processing {len(frames)} frames from dji-log output")
            
            # Extract top-level details (has summary stats)
            details = data.get('details', {})
            
            # Group frames into separate flights based on motor state
            flights = self.group_frames_into_flights(frames, details)
            
            logger.info(f"Grouped into {len(flights)} separate flights")
            return flights
            
        except Exception as e:
            logger.error(f"Error converting dji-log output: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return None
    
    def group_frames_into_flights(self, frames: List[Dict], details: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Group frames into separate flights based on motor on/off or time gaps."""
        flights = []
        current_flight_frames = []
        
        for i, frame in enumerate(frames):
            osd = frame.get('osd', {})
            
            # Check if motor is on (indicates flying) - snake_case as per docs
            is_motor_on = osd.get('is_motor_on', False)
            
            if is_motor_on:
                current_flight_frames.append(frame)
            else:
                # Motor off - end of flight
                if current_flight_frames:
                    # Process this flight
                    flight_data = self.process_flight_frames(current_flight_frames, details)
                    if flight_data:
                        flights.append(flight_data)
                    current_flight_frames = []
        
        # Process last flight if any
        if current_flight_frames:
            flight_data = self.process_flight_frames(current_flight_frames, details)
            if flight_data:
                flights.append(flight_data)
        
        # If no motor-based grouping worked, treat all as one flight
        if not flights and frames:
            flight_data = self.process_flight_frames(frames, details)
            if flight_data:
                flights = [flight_data]
        
        return flights
    
    def process_flight_frames(self, frames: List[Dict], details: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a group of frames into a single flight record."""
        if not frames:
            return None
        
        start_time = None
        end_time = None
        max_height = 0  # Use height instead of altitude (as per docs)
        max_speed = 0
        total_distance = 0
        start_lat = None
        start_lon = None
        end_lat = None
        end_lon = None
        prev_lat = None
        prev_lon = None
        gps_path = []  # Store GPS coordinates for map
        
        for frame in frames:
            osd = frame.get('osd', {})
            custom = frame.get('custom', {})
            
            # Extract timestamp
            if 'dateTime' in custom:
                frame_time = custom['dateTime']
                if frame_time and not frame_time.startswith('1970-01-01'):
                    if start_time is None:
                        start_time = frame_time
                    end_time = frame_time
            
            # Extract GPS and calculate distance
            lat = osd.get('latitude')
            lon = osd.get('longitude')
            if lat and lon and -90 <= lat <= 90 and -180 <= lon <= 180:
                if start_lat is None:
                    start_lat = lat
                    start_lon = lon
                
                # Add to GPS path (sample every 10th frame to reduce size)
                if len(gps_path) == 0 or len(frames) <= 100 or (len(gps_path) * 10 < len(frames)):
                    gps_path.append({
                        'lat': round(lat, 7),
                        'lon': round(lon, 7),
                        'alt': round(osd.get('height', 0), 2)
                    })
                
                # Calculate distance using Haversine formula
                if prev_lat is not None and prev_lon is not None:
                    distance = self.haversine_distance(prev_lat, prev_lon, lat, lon)
                    total_distance += distance
                
                prev_lat = lat
                prev_lon = lon
                end_lat = lat
                end_lon = lon
            
            # Extract max_height (height above takeoff point, not altitude MSL)
            height = osd.get('height', 0)
            if height and 0 <= height <= 10000:
                max_height = max(max_height, height)
            
            # Speed calculation from x_speed, y_speed (snake_case as per docs)
            x_speed = abs(osd.get('x_speed', 0))
            y_speed = abs(osd.get('y_speed', 0))
            total_speed = (x_speed ** 2 + y_speed ** 2) ** 0.5
            if total_speed and 0 <= total_speed <= 200:
                max_speed = max(max_speed, total_speed)
        
        # Get duration from fly_time field (snake_case as per docs)
        duration_seconds = 0
        if frames:
            last_frame_osd = frames[-1].get('osd', {})
            fly_time = last_frame_osd.get('fly_time', 0)
            if fly_time and 0 < fly_time <= 18000:
                duration_seconds = int(fly_time)
                logger.info(f"Using fly_time from OSD: {duration_seconds}s")
        
        # Fallback to timestamp calculation
        if duration_seconds == 0 and start_time and end_time:
            try:
                start_dt = datetime.fromisoformat(start_time.replace('Z', '+00:00'))
                end_dt = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
                calc_duration = (end_dt - start_dt).total_seconds()
                if 0 < calc_duration <= 18000:
                    duration_seconds = int(calc_duration)
            except:
                pass
        
        # Use details from top-level if available (more accurate)
        if details:
            # FrameDetails has summary stats
            if 'total_distance' in details:
                total_distance = details['total_distance']
                logger.info(f"Using total_distance from details: {total_distance}m")
            
            if 'max_height' in details:
                max_height = details['max_height']
                logger.info(f"Using max_height from details: {max_height}m")
            
            if 'max_horizontal_speed' in details:
                max_speed = details['max_horizontal_speed']
                logger.info(f"Using max_horizontal_speed from details: {max_speed}m/s")
            
            if 'total_time' in details and duration_seconds == 0:
                duration_seconds = int(details['total_time'])
                logger.info(f"Using total_time from details: {duration_seconds}s")
        
        # Extract aircraft info from details
        aircraft_name = details.get('aircraft_name') if details else None
        aircraft_serial = details.get('aircraft_sn') if details else None
        
        logger.info(f"Extracted GPS path with {len(gps_path)} points")
        
        return {
            'start_time': start_time,
            'end_time': end_time,
            'duration_seconds': duration_seconds,
            'start_latitude': start_lat,
            'start_longitude': start_lon,
            'end_latitude': end_lat,
            'end_longitude': end_lon,
            'max_altitude': max_height,  # Using height (relative to takeoff)
            'max_speed': max_speed,
            'max_distance': total_distance,  # Total distance traveled
            'flight_hours': duration_seconds / 3600,
            'aircraft_name': aircraft_name,
            'aircraft_serial': aircraft_serial,
            'file_hash': self.file_hash,
            'data_points': len(frames),
            'parser': 'dji-log-binary-v0.5.7',
            'gps_path': gps_path  # Array of GPS coordinates for map
        }
    
    def haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate distance between two GPS points using Haversine formula (in meters)."""
        from math import radians, sin, cos, sqrt, atan2
        
        R = 6371000  # Earth radius in meters
        
        lat1_rad = radians(lat1)
        lat2_rad = radians(lat2)
        delta_lat = radians(lat2 - lat1)
        delta_lon = radians(lon2 - lon1)
        
        a = sin(delta_lat / 2) ** 2 + cos(lat1_rad) * cos(lat2_rad) * sin(delta_lon / 2) ** 2
        c = 2 * atan2(sqrt(a), sqrt(1 - a))
        
        return R * c
    
    def parse_binary_fallback(self, data: bytes) -> List[Dict[str, Any]]:
        """Fallback binary parsing (basic extraction)."""
        logger.info("Using fallback binary parser")
        
        # Create basic flight record
        return [{
            'start_time': datetime.now().isoformat(),
            'end_time': datetime.now().isoformat(),
            'duration_seconds': 0,
            'start_latitude': None,
            'start_longitude': None,
            'end_latitude': None,
            'end_longitude': None,
            'max_altitude': 0.0,
            'max_speed': 0.0,
            'max_distance': 0.0,
            'flight_hours': 0.0,
            'aircraft_name': None,
            'aircraft_serial': None,
            'file_hash': self.file_hash,
            'data_points': 0,
            'parser': 'binary-fallback',
            'note': 'Limited parsing - binary DJI log requires dji-log tool or export to CSV'
        }]

@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(e):
    """Handle file size limit exceeded."""
    return jsonify({
        'success': False,
        'error': f'File too large. Maximum size is {MAX_FILE_SIZE // (1024*1024)}MB'
    }), 413

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'dji_api_key_configured': bool(DJI_API_KEY)
    })

@app.route('/parse-json', methods=['POST'])
def parse_json():
    """Laravel-compatible endpoint - parse uploaded file and return JSON."""
    try:
        if 'file' not in request.files:
            return jsonify({
                'success': False,
                'error': 'No file provided'
            }), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({
                'success': False,
                'error': 'No file selected'
            }), 400
        
        if not allowed_file(file.filename):
            return jsonify({
                'success': False,
                'error': 'Invalid file type. Only .txt and .csv files are allowed'
            }), 400
        
        # Read file data
        file_data = file.read()
        
        # Parse the file
        parser = DjiLogParser(file_data, file.filename)
        flights = parser.parse()
        
        return jsonify({
            'success': True,
            'flights': flights,
            'file_info': {
                'filename': file.filename,
                'size': len(file_data),
                'hash': parser.file_hash
            },
            'parsing_stats': {
                'flights_found': len(flights),
                'file_size_bytes': len(file_data),
                'parser_used': flights[0].get('parser', 'unknown') if flights else 'none'
            }
        })
        
    except Exception as e:
        logger.error(f"Error parsing file: {str(e)}")
        return jsonify({
            'success': False,
            'error': f'Parsing failed: {str(e)}'
        }), 500

@app.route('/frames', methods=['GET', 'POST'])
def view_frames():
    """View detailed frame data in table format."""
    try:
        if request.method == 'POST':
            if 'file' not in request.files:
                return '<h1>Error</h1><p>No file uploaded</p>', 400
            
            file = request.files['file']
            if file.filename == '':
                return '<h1>Error</h1><p>No file selected</p>', 400
            
            file_data = file.read()
            filename = file.filename
        else:
            # Use sample file
            sample_path = os.path.join(os.path.dirname(__file__), 'sample-logs.txt')
            if not os.path.exists(sample_path):
                return '<h1>Error</h1><p>Sample file not found</p>', 404
            with open(sample_path, 'rb') as f:
                file_data = f.read()
            filename = 'sample-logs.txt'
        
        # Parse with dji-log
        parser = DjiLogParser(file_data, filename)
        
        # Get raw frames from dji-log
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt', mode='wb') as tmp_file:
            tmp_file.write(file_data)
            tmp_path = tmp_file.name
        
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix='.json', mode='w') as json_file:
                json_path = json_file.name
            
            try:
                cmd = ['dji-log', tmp_path, '--output', json_path]
                if DJI_API_KEY:
                    cmd.extend(['--api-key', DJI_API_KEY])
                
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                
                if result.returncode != 0:
                    return f'<h1>Error</h1><p>dji-log failed: {result.stderr}</p>', 500
                
                with open(json_path, 'r') as f:
                    data = json.load(f)
                
                frames = data.get('frames', [])
                
                # Build HTML table
                html = f'''
<!DOCTYPE html>
<html>
<head>
    <title>DJI Log Frames - {filename}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1800px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #007bff; padding-bottom: 10px; }}
        .stats {{ background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 20px 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; }}
        .stat {{ background: white; padding: 15px; border-radius: 5px; border-left: 4px solid #007bff; }}
        .stat-label {{ font-size: 11px; color: #666; text-transform: uppercase; }}
        .stat-value {{ font-size: 20px; font-weight: bold; color: #333; margin-top: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; font-size: 13px; }}
        th {{ background: #343a40; color: white; padding: 10px; text-align: left; position: sticky; top: 0; }}
        td {{ padding: 8px; border-bottom: 1px solid #dee2e6; }}
        tr:hover {{ background: #f8f9fa; }}
        tr:nth-child(even) {{ background: #f8f9fa; }}
        .scroll-container {{ overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🚁 DJI Flight Log Frames</h1>
        <p><strong>File:</strong> {filename} | <strong>Total Frames:</strong> {len(frames):,}</p>
        
        <div class="stats">
            <div class="stat">
                <div class="stat-label">Total Frames</div>
                <div class="stat-value">{len(frames):,}</div>
            </div>
            <div class="stat">
                <div class="stat-label">File Size</div>
                <div class="stat-value">{len(file_data) / 1024:.1f} KB</div>
            </div>
        </div>
        
        <div class="scroll-container">
            <table>
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Time</th>
                        <th>Latitude</th>
                        <th>Longitude</th>
                        <th>Altitude (m)</th>
                        <th>Height (m)</th>
                        <th>X Speed</th>
                        <th>Y Speed</th>
                        <th>Z Speed</th>
                        <th>Fly Time (s)</th>
                        <th>Motor On</th>
                        <th>GPS Num</th>
                        <th>Battery %</th>
                        <th>Pitch</th>
                        <th>Roll</th>
                        <th>Yaw</th>
                    </tr>
                </thead>
                <tbody>
'''
                
                # Show first 100 frames
                for i, frame in enumerate(frames[:100]):
                    osd = frame.get('osd', {})
                    custom = frame.get('custom', {})
                    battery = frame.get('battery', {})
                    
                    html += f'''
                    <tr>
                        <td>{i+1}</td>
                        <td>{custom.get('dateTime', '')[:19]}</td>
                        <td>{osd.get('latitude', 0):.6f}</td>
                        <td>{osd.get('longitude', 0):.6f}</td>
                        <td>{osd.get('altitude', 0):.2f}</td>
                        <td>{osd.get('height', 0):.2f}</td>
                        <td>{osd.get('x_speed', 0):.2f}</td>
                        <td>{osd.get('y_speed', 0):.2f}</td>
                        <td>{osd.get('z_speed', 0):.2f}</td>
                        <td>{osd.get('fly_time', 0):.1f}</td>
                        <td>{'✅' if osd.get('is_motor_on') else '❌'}</td>
                        <td>{osd.get('gps_num', 0)}</td>
                        <td>{battery.get('charge_level', 0)}%</td>
                        <td>{osd.get('pitch', 0):.1f}°</td>
                        <td>{osd.get('roll', 0):.1f}°</td>
                        <td>{osd.get('yaw', 0):.1f}°</td>
                    </tr>
'''
                
                html += '''
                </tbody>
            </table>
        </div>
        
        <p style="margin-top: 20px; color: #666; font-size: 13px;">
            Showing first 100 frames of ''' + str(len(frames)) + ''' total. 
            <a href="/parse-json" style="color: #007bff;">Back to Parser</a> | 
            <a href="/" style="color: #007bff;">Upload New File</a>
        </p>
    </div>
</body>
</html>
'''
                return html
                
            finally:
                if os.path.exists(json_path):
                    os.unlink(json_path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
                
    except Exception as e:
        logger.error(f"Error in frames view: {e}")
        import traceback
        return f'<h1>Error</h1><pre>{traceback.format_exc()}</pre>', 500

@app.route('/', methods=['GET'])
@app.route('/debug', methods=['GET'])
def debug_ui():
    """Debug upload interface."""
    return render_template_string('''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DJI Log Parser - Debug Tool</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        .header h1 { font-size: 32px; margin-bottom: 10px; }
        .upload-section {
            padding: 30px;
            background: #f8f9fa;
        }
        .upload-box {
            background: white;
            border: 3px dashed #007bff;
            border-radius: 8px;
            padding: 40px;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s;
        }
        .upload-box:hover {
            border-color: #0056b3;
            background: #f0f8ff;
        }
        input[type="file"] { display: none; }
        .btn {
            background: #007bff;
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 6px;
            font-size: 16px;
            cursor: pointer;
            margin: 10px 5px;
            transition: all 0.3s;
        }
        .btn:hover { background: #0056b3; }
        .btn:disabled { background: #6c757d; cursor: not-allowed; }
        .results { padding: 30px; }
        pre {
            background: #263238;
            color: #aed581;
            padding: 20px;
            border-radius: 8px;
            overflow-x: auto;
            max-height: 600px;
        }
        .stat-box {
            display: inline-block;
            background: #007bff;
            color: white;
            padding: 15px 25px;
            border-radius: 8px;
            margin: 10px;
            text-align: center;
        }
        .stat-label { font-size: 12px; opacity: 0.9; }
        .stat-value { font-size: 28px; font-weight: bold; margin-top: 5px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🚁 DJI Flight Log Parser</h1>
            <p>Upload & Parse DJI Logs with API Key Support</p>
        </div>
        
        <div class="upload-section">
            <div class="upload-box" onclick="document.getElementById('fileInput').click()">
                <h2 style="color: #007bff; margin-bottom: 15px;">📁 Drop DJI Log File Here</h2>
                <p style="color: #6c757d;">or click to browse</p>
                <input type="file" id="fileInput" accept=".txt,.csv" onchange="handleFileSelect(event)">
            </div>
            <div style="text-align: center; margin-top: 20px;">
                <button class="btn" id="parseBtn" onclick="parseFile()" disabled>Parse File</button>
                <a href="/frames" class="btn" style="text-decoration: none; display: inline-block;">View Sample Frames Table</a>
            </div>
            <p id="fileName" style="text-align: center; margin-top: 10px; color: #666;"></p>
        </div>

        <div id="results" class="results"></div>
    </div>

    <script>
        let selectedFile = null;

        function handleFileSelect(event) {
            selectedFile = event.target.files[0];
            const fileNameEl = document.getElementById('fileName');
            const parseBtn = document.getElementById('parseBtn');
            
            if (selectedFile) {
                fileNameEl.textContent = `Selected: ${selectedFile.name} (${(selectedFile.size / 1024).toFixed(2)} KB)`;
                parseBtn.disabled = false;
            }
        }

        async function parseFile() {
            if (!selectedFile) return;
            
            const resultsDiv = document.getElementById('results');
            const parseBtn = document.getElementById('parseBtn');
            
            parseBtn.disabled = true;
            resultsDiv.innerHTML = '<div style="text-align:center;padding:40px;"><h2>Parsing...</h2></div>';

            const formData = new FormData();
            formData.append('file', selectedFile);

            try {
                const response = await fetch('/parse-json', {
                    method: 'POST',
                    body: formData
                });

                const data = await response.json();
                
                if (data.success) {
                    const flight = data.flights[0] || {};
                    resultsDiv.innerHTML = `
                        <h2>✅ Parse Successful</h2>
                        <div>
                            <div class="stat-box">
                                <div class="stat-label">Records</div>
                                <div class="stat-value">${flight.data_points?.toLocaleString() || 0}</div>
                            </div>
                            <div class="stat-box">
                                <div class="stat-label">Duration</div>
                                <div class="stat-value">${(flight.flight_hours || 0).toFixed(2)} hrs</div>
                            </div>
                            <div class="stat-box">
                                <div class="stat-label">Max Altitude</div>
                                <div class="stat-value">${(flight.max_altitude || 0).toFixed(1)} m</div>
                            </div>
                        </div>
                        <h3 style="margin-top: 30px;">Full Response:</h3>
                        <pre>${JSON.stringify(data, null, 2)}</pre>
                    `;
                } else {
                    resultsDiv.innerHTML = `
                        <h2 style="color: #dc3545;">❌ Parse Failed</h2>
                        <p>${data.error}</p>
                        <pre>${JSON.stringify(data, null, 2)}</pre>
                    `;
                }
            } catch (error) {
                resultsDiv.innerHTML = `<h2 style="color: #dc3545;">Error: ${error.message}</h2>`;
            } finally {
                parseBtn.disabled = false;
            }
        }
    </script>
</body>
</html>
    ''')

if __name__ == '__main__':
    logger.info(f"Starting DJI Log Parser API Service")
    logger.info(f"Host: {HOST}, Port: {PORT}")
    logger.info(f"Max file size: {MAX_FILE_SIZE // (1024*1024)}MB")
    logger.info(f"DJI API Key configured: {bool(DJI_API_KEY)}")
    
    app.run(host=HOST, port=PORT, debug=False)
