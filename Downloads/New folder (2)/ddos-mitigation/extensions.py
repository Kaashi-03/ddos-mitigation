"""
Shared Flask extension instances.
Imported by app.py (init_app) and by model/service modules (avoid circular imports).
"""
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO

db = SQLAlchemy()
socketio = SocketIO()
