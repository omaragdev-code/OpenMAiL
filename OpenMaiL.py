#!/usr/bin/env python3
"""
OpenMaiL - Advanced Text Steganography System
Professional-grade implementation with encryption and AI threat detection.
"""

import sys
import os
import json
import base64
import hashlib
import hmac
import secrets
import threading
import zlib
import time
import queue
import socket
import ssl
import email
import smtplib
import sqlite3
import bcrypt
import numpy as np
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from typing import Tuple, Optional, Dict, Any, Callable, List
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, ed25519
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature, InvalidTag

from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

# Try to import QtWebEngineWidgets, but handle the case where it's not available
try:
    from PyQt5.QtWebEngineWidgets import QWebEngineView, QWebEnginePage
    WEBENGINE_AVAILABLE = True
except ImportError:
    WEBENGINE_AVAILABLE = False
    print("Warning: PyQt5.QtWebEngineWidgets not available. Web view functionality will be disabled.")
    print("To install it, run: pip install PyQt5-WebEngine")

from PyQt5.QtNetwork import QTcpSocket, QTcpServer, QAbstractSocket

from PIL import Image
import numpy as np

# Constants
DEFAULT_RSA_KEY_SIZE = 2048
DEFAULT_AES_KEY_SIZE = 32
DEFAULT_ITERATIONS = 50000
STEGANOGRAPHY_MARKER = b"STEG_V5"
MAX_TEXT_SIZE = 10485760
BLOCK_SIZE = 8192  # Optimized block size for fastest processing
DB_PATH = "openmail.db"  # SQLite database path
DB_VERSION = 1  # Database version for migration

# --- HELPER FUNCTION FOR LOGO ---
def create_app_icon():
    """Create a simple application icon (an envelope)."""
    icon_pixmap = QPixmap(64, 64)
    icon_pixmap.fill(Qt.transparent)  # Transparent background

    painter = QPainter(icon_pixmap)
    painter.setRenderHint(QPainter.Antialiasing)  # Smooth edges

    # Draw a blue envelope
    painter.setBrush(QBrush(QColor(41, 128, 185)))  # A nice blue color
    painter.setPen(Qt.NoPen)
    painter.drawRoundedRect(5, 15, 54, 35, 5, 5)  # The envelope body

    # Draw the envelope flap lines
    painter.setPen(QPen(QColor(255, 255, 255), 2))  # White lines
    painter.drawLine(5, 15, 32, 32)  # Left flap line
    painter.drawLine(59, 15, 32, 32)  # Right flap line

    painter.end()

    return QIcon(icon_pixmap)

# --- AI THREAT DETECTION ---

class AIThreatDetector:
    """Mock implementation of AI threat detection"""

    def __init__(self, model_path, sensitivity=0.95):
        self.model_path = model_path
        self.sensitivity = sensitivity

    def analyze(self, text):
        """Analyze text for threats using mock AI"""
        # In reality, this would use a trained AI model
        # For now, we'll use simple heuristics
        threat_score = 0.0

        # Check for suspicious keywords
        suspicious_keywords = ['urgent', 'verify account', 'click here', 'prize', 'winner']
        content = text.lower()

        for keyword in suspicious_keywords:
            if keyword in content:
                threat_score += 0.2

        # Check for suspicious links
        if 'http' in content and ('bit.ly' in content or 'tinyurl.com' in content):
            threat_score += 0.3

        # Random factor to simulate AI uncertainty
        threat_score += np.random.uniform(0, 0.2)

        # Normalize to 0-1 range
        threat_score = min(1.0, threat_score)

        return {
            'threat_score': threat_score,
            'is_threat': threat_score > self.sensitivity,
            'analysis': 'Mock AI analysis'
        }

# --- DATABASE MANAGEMENT ---

class DatabaseManager:
    """Manages the SQLite database for storing user data and application data"""

    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self.init_database()

    def init_database(self):
        """Initialize database with required tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Create metadata table to track database version
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        ''')

        # Check current database version
        cursor.execute("SELECT value FROM metadata WHERE key = 'version'")
        result = cursor.fetchone()
        current_version = int(result[0]) if result else 0

        # Create users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                public_key TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Create application data table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS app_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                data_type TEXT NOT NULL,
                data_content TEXT NOT NULL,
                data_hash TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')

        # Create chat messages table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender_id) REFERENCES users (id),
                FOREIGN KEY (recipient_id) REFERENCES users (id)
            )
        ''')

        # Create contacts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                contact_name TEXT NOT NULL,
                contact_email TEXT NOT NULL,
                contact_user_id INTEGER,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id),
                FOREIGN KEY (contact_user_id) REFERENCES users (id)
            )
        ''')

        # Update database version if needed
        if current_version < DB_VERSION:
            cursor.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('version', ?)", (str(DB_VERSION),))

        conn.commit()
        conn.close()

    def create_user(self, username: str, email: str, password: str, public_key: str = None) -> int:
        """Create a new user in database"""
        salt = secrets.token_hex(16)
        password_hash = self.hash_password(password, salt)

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, salt, public_key)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, email, password_hash, salt, public_key))

            user_id = cursor.lastrowid
            conn.commit()
            return user_id
        except sqlite3.IntegrityError:
            conn.close()
            raise ValueError("Username or email already exists")
        finally:
            conn.close()

    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """Authenticate a user and return user data if successful"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT id, username, email, password_hash, salt, public_key
            FROM users WHERE username = ?
        ''', (username,))

        user_data = cursor.fetchone()
        conn.close()

        if not user_data:
            return None

        user_id, username, email, password_hash, salt, public_key = user_data

        if self.verify_password(password, password_hash, salt):
            return {
                'id': user_id,
                'username': username,
                'email': email,
                'public_key': public_key
            }

        return None

    def update_user(self, user_id: int, username: str = None, email: str = None, password: str = None):
        """Update user information"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            if username:
                cursor.execute("UPDATE users SET username = ? WHERE id = ?", (username, user_id))
            if email:
                cursor.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
            if password:
                salt = secrets.token_hex(16)
                password_hash = self.hash_password(password, salt)
                cursor.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?", 
                              (password_hash, salt, user_id))

            conn.commit()
            return True
        except Exception as e:
            print(f"Error updating user: {str(e)}")
            return False
        finally:
            conn.close()

    def delete_user(self, user_id: int):
        """Delete a user account"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
            cursor.execute("DELETE FROM app_data WHERE user_id = ?", (user_id,))
            cursor.execute("DELETE FROM chat_messages WHERE sender_id = ? OR recipient_id = ?", (user_id, user_id))
            cursor.execute("DELETE FROM contacts WHERE user_id = ?", (user_id,))
            conn.commit()
            return True
        except Exception as e:
            print(f"Error deleting user: {str(e)}")
            return False
        finally:
            conn.close()

    def get_user_by_email(self, email: str) -> Optional[Dict]:
        """Get user by email address"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT id, username, email, password_hash, salt, public_key
            FROM users WHERE email = ?
        ''', (email,))

        user_data = cursor.fetchone()
        conn.close()

        if not user_data:
            return None

        user_id, username, email, password_hash, salt, public_key = user_data

        return {
            'id': user_id,
            'username': username,
            'email': email,
            'public_key': public_key
        }

    def store_app_data(self, user_id: int, data_type: str, data_content: str, 
                      data_hash: str) -> int:
        """Store application data in database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO app_data (user_id, data_type, data_content, data_hash)
            VALUES (?, ?, ?, ?)
        ''', (user_id, data_type, data_content, data_hash))

        data_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return data_id

    def get_app_data(self, user_id: int, data_type: str = None, limit: int = 100) -> List[Dict]:
        """Get application data for a user"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        if data_type:
            cursor.execute('''
                SELECT id, data_type, data_content, data_hash, timestamp
                FROM app_data
                WHERE user_id = ? AND data_type = ?
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (user_id, data_type, limit))
        else:
            cursor.execute('''
                SELECT id, data_type, data_content, data_hash, timestamp
                FROM app_data
                WHERE user_id = ?
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (user_id, limit))

        data_list = []
        for row in cursor.fetchall():
            data_list.append({
                'id': row[0],
                'data_type': row[1],
                'data_content': row[2],
                'data_hash': row[3],
                'timestamp': row[4]
            })

        conn.close()
        return data_list

    def store_chat_message(self, sender_id: int, recipient_id: int, message: str) -> int:
        """Store a chat message in database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO chat_messages (sender_id, recipient_id, message)
            VALUES (?, ?, ?)
        ''', (sender_id, recipient_id, message))

        message_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return message_id

    def get_chat_messages(self, user_id: int, other_user_id: int = None, limit: int = 100) -> List[Dict]:
        """Get chat messages for a user"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        if other_user_id:
            cursor.execute('''
                SELECT u.username as sender, m.message, m.timestamp
                FROM chat_messages m
                JOIN users u ON m.sender_id = u.id
                WHERE (m.sender_id = ? AND m.recipient_id = ?) 
                   OR (m.sender_id = ? AND m.recipient_id = ?)
                ORDER BY m.timestamp DESC
                LIMIT ?
            ''', (user_id, other_user_id, other_user_id, user_id, limit))
        else:
            cursor.execute('''
                SELECT DISTINCT u.username as sender, m.message, m.timestamp
                FROM chat_messages m
                JOIN users u ON m.sender_id = u.id
                WHERE m.recipient_id = ? OR m.sender_id = ?
                ORDER BY m.timestamp DESC
                LIMIT ?
            ''', (user_id, user_id, limit))

        messages = []
        for row in cursor.fetchall():
            messages.append({
                'sender': row[0],
                'message': row[1],
                'timestamp': row[2]
            })

        conn.close()
        return messages

    def get_all_users(self) -> List[Dict]:
        """Get all users for chat selection"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT id, username, email
            FROM users
            ORDER BY username
        ''')

        users = []
        for row in cursor.fetchall():
            users.append({
                'id': row[0],
                'username': row[1],
                'email': row[2]
            })

        conn.close()
        return users

    def add_contact(self, user_id: int, contact_name: str, contact_email: str, contact_user_id: int = None) -> int:
        """Add a contact for a user"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO contacts (user_id, contact_name, contact_email, contact_user_id)
                VALUES (?, ?, ?, ?)
            ''', (user_id, contact_name, contact_email, contact_user_id))

            contact_id = cursor.lastrowid
            conn.commit()
            return contact_id
        except Exception as e:
            print(f"Error adding contact: {str(e)}")
            return -1
        finally:
            conn.close()

    def get_contacts(self, user_id: int) -> List[Dict]:
        """Get all contacts for a user"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT c.id, c.contact_name, c.contact_email, u.username, u.email
            FROM contacts c
            LEFT JOIN users u ON c.contact_user_id = u.id
            WHERE c.user_id = ?
            ORDER BY c.contact_name
        ''', (user_id,))

        contacts = []
        for row in cursor.fetchall():
            contacts.append({
                'id': row[0],
                'contact_name': row[1],
                'contact_email': row[2],
                'contact_username': row[3],
                'contact_user_email': row[4]
            })

        conn.close()
        return contacts

    def delete_contact(self, contact_id: int) -> bool:
        """Delete a contact"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("DELETE FROM contacts WHERE id = ?", (contact_id,))
            conn.commit()
            return True
        except Exception as e:
            print(f"Error deleting contact: {str(e)}")
            return False
        finally:
            conn.close()

    @staticmethod
    def hash_password(password: str, salt: str) -> str:
        """Hash a password with a salt using PBKDF2"""
        # Use PBKDF2 with SHA-256
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt.encode(),
            iterations=100000,
            backend=default_backend()
        )
        return base64.b64encode(kdf.derive(password.encode())).decode()
    
    @staticmethod
    def hash_account(account_data: Dict) -> str:
        """Create a hash of account data for verification"""
        account_str = f"{account_data.get('username', '')}{account_data.get('email', '')}{account_data.get('created_at', '')}"
        return hashlib.sha256(account_str.encode()).hexdigest()

    @staticmethod
    def verify_password(password: str, password_hash: str, salt: str) -> bool:
        """Verify a password against its hash"""
        return DatabaseManager.hash_password(password, salt) == password_hash

# --- DATA CLASSES ---

@dataclass
class SecureData:
    """Base class for secure data"""
    id: str = field(default_factory=lambda: secrets.token_hex(16))
    user_id: int = 0
    data_type: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    encrypted_content: bytes = b""
    data_hash: str = ""
    
    def to_dict(self) -> Dict:
        return {
            'id': self.id,
            'user_id': self.user_id,
            'data_type': self.data_type,
            'timestamp': self.timestamp,
            'encrypted_content': base64.b64encode(self.encrypted_content).decode(),
            'data_hash': self.data_hash
        }
    
    @classmethod
    def from_dict(cls, data: Dict):
        secure_data = cls()
        secure_data.id = data.get('id', secrets.token_hex(16))
        secure_data.user_id = data.get('user_id', 0)
        secure_data.data_type = data.get('data_type', '')
        secure_data.timestamp = data.get('timestamp', datetime.now().isoformat())
        secure_data.encrypted_content = base64.b64decode(data.get('encrypted_content', ''))
        secure_data.data_hash = data.get('data_hash', '')
        return secure_data

# --- STEGANOGRAPHY ENGINE ---

class FastSteganographyEngine:
    """Ultra-optimized steganography engine using vectorized operations"""

    @staticmethod
    def hide_text_in_image(image_path: str, text: str, output_path: str,
                           progress_callback: Optional[Callable] = None) -> None:
        """Hide text in image with maximum speed using NumPy vectorization"""
        try:
            if not text:
                raise ValueError("Text cannot be empty")
            if not os.path.exists(image_path):
                raise FileNotFoundError(f"Image not found")

            text_bytes = text.encode('utf-8')
            if len(text_bytes) > MAX_TEXT_SIZE:
                raise ValueError(f"Text too large")

            with Image.open(image_path) as img:
                if img.mode != 'RGB':
                    img = img.convert('RGB')

                img_array = np.array(img, dtype=np.uint8)
                height, width = img_array.shape[:2]
                total_pixels = height * width * 3

                max_capacity = (total_pixels - len(STEGANOGRAPHY_MARKER) * 8 - 64) // 8
                if len(text_bytes) > max_capacity:
                    raise ValueError(f"Text too large for image")

                # Prepare data with marker and length
                data = STEGANOGRAPHY_MARKER + len(text_bytes).to_bytes(8, 'big') + text_bytes
                data_bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))

                # Flatten image and convert to flat array
                img_flat = img_array.flatten()

                # Vectorized LSB embedding
                mask = np.ones(len(img_flat), dtype=np.uint8) * 0xFE
                bits_padded = np.zeros(len(img_flat), dtype=np.uint8)
                bits_padded[:len(data_bits)] = data_bits

                img_flat = (img_flat & mask) | bits_padded
                img_array = img_flat.reshape(img_array.shape)

                if progress_callback:
                    progress_callback(50)

                # Save with optimal parameters
                result_img = Image.fromarray(img_array, 'RGB')

                output_format = 'PNG'
                if output_path.lower().endswith(('.jpg', '.jpeg')):
                    output_format = 'JPEG'
                elif output_path.lower().endswith('.bmp'):
                    output_format = 'BMP'

                save_kwargs = {}
                if output_format == 'JPEG':
                    save_kwargs = {'quality': 95, 'optimize': True}
                else:
                    save_kwargs = {'optimize': True}

                result_img.save(output_path, format=output_format, **save_kwargs)

                if progress_callback:
                    progress_callback(100)

        except Exception as e:
            raise Exception(f"Hide failed: {str(e)}")

    @staticmethod
    def extract_text_from_image(image_path: str,
                                progress_callback: Optional[Callable] = None) -> str:
        """Extract text from image with maximum speed"""
        try:
            if not os.path.exists(image_path):
                raise FileNotFoundError(f"Image not found")

            with Image.open(image_path) as img:
                if img.mode != 'RGB':
                    img = img.convert('RGB')

                img_array = np.array(img, dtype=np.uint8)
                img_flat = img_array.flatten()

                # Extract LSBs using vectorized operations
                lsbs = np.bitwise_and(img_flat, 1)
                data_bits = np.packbits(lsbs)

                if progress_callback:
                    progress_callback(50)

                # Find marker
                data = bytes(data_bits)
                marker_index = data.find(STEGANOGRAPHY_MARKER)

                if marker_index == -1:
                    raise ValueError("No hidden text found")

                # Extract length
                length_start = marker_index + len(STEGANOGRAPHY_MARKER)
                text_length = int.from_bytes(data[length_start:length_start + 8], 'big')

                # Extract text
                text_start = length_start + 8
                text_end = text_start + text_length

                if text_end > len(data):
                    raise ValueError("Corrupted data")

                text_bytes = data[text_start:text_end]

                try:
                    text = text_bytes.decode('utf-8')
                except UnicodeDecodeError:
                    text = text_bytes.decode('utf-8', errors='replace')

                if progress_callback:
                    progress_callback(100)

                return text

        except Exception as e:
            raise Exception(f"Extract failed: {str(e)}")

    @staticmethod
    def calculate_max_text_capacity(image_path: str) -> int:
        try:
            if not os.path.exists(image_path):
                return 0
            with Image.open(image_path) as img:
                if img.mode != 'RGB':
                    img = img.convert('RGB')
                total = img.size[0] * img.size[1] * 3
                capacity = (total - len(STEGANOGRAPHY_MARKER) * 8 - 64) // 8
                return min(capacity, MAX_TEXT_SIZE)
        except:
            return 0

# --- ENCRYPTION ENGINE ---

class EncryptedTextPackage:
    """Encrypted text package"""

    def __init__(self):
        self.version = "5.0"
        self.algorithm = "AES-256-GCM"
        self.encrypted_key = b''
        self.iv = b''
        self.ciphertext = b''
        self.hmac = b''
        self.hmac_key = b''
        self.timestamp = ""
        self.compressed = True
        self.password_protected = False
        self.password_salt = b''
        self.password_hash = b''
        self.password_iterations = DEFAULT_ITERATIONS
        self.data_hash = ""

    def to_dict(self) -> Dict:
        return {
            'version': self.version,
            'algorithm': self.algorithm,
            'encrypted_key': base64.b64encode(self.encrypted_key).decode(),
            'iv': base64.b64encode(self.iv).decode(),
            'ciphertext': base64.b64encode(self.ciphertext).decode(),
            'hmac': base64.b64encode(self.hmac).decode(),
            'hmac_key': base64.b64encode(self.hmac_key).decode(),
            'timestamp': self.timestamp,
            'compressed': self.compressed,
            'password_protected': self.password_protected,
            'password_salt': base64.b64encode(self.password_salt).decode() if self.password_salt else '',
            'password_hash': base64.b64encode(self.password_hash).decode() if self.password_hash else '',
            'password_iterations': self.password_iterations,
            'data_hash': self.data_hash
        }

    @classmethod
    def from_dict(cls, data: Dict):
        pkg = cls()
        required = ['version', 'algorithm', 'encrypted_key', 'iv', 'ciphertext', 'hmac', 'hmac_key']
        for field in required:
            if field not in data:
                raise ValueError(f"Missing: {field}")

        pkg.version = data.get('version', '5.0')
        pkg.algorithm = data.get('algorithm', 'AES-256-GCM')
        pkg.encrypted_key = base64.b64decode(data['encrypted_key'])
        pkg.iv = base64.b64decode(data['iv'])
        pkg.ciphertext = base64.b64decode(data['ciphertext'])
        pkg.hmac = base64.b64decode(data['hmac'])
        pkg.hmac_key = base64.b64decode(data['hmac_key'])
        pkg.timestamp = data.get('timestamp', '')
        pkg.compressed = data.get('compressed', True)
        pkg.password_protected = data.get('password_protected', False)
        pkg.password_salt = base64.b64decode(data.get('password_salt', '')) if data.get('password_salt') else b''
        pkg.password_hash = base64.b64decode(data.get('password_hash', '')) if data.get('password_hash') else b''
        pkg.password_iterations = data.get('password_iterations', DEFAULT_ITERATIONS)
        pkg.data_hash = data.get('data_hash', '')

        return pkg

class KeyManager:
    """Key management with encryption"""

    def __init__(self):
        self.rsa_private_key = None
        self.rsa_public_key = None
        self.ed25519_private_key = None
        self.ed25519_public_key = None
        self.contacts = {}  # Store contact public keys

    def generate_rsa_keys(self, key_size: int = DEFAULT_RSA_KEY_SIZE):
        self.rsa_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        self.rsa_public_key = self.rsa_private_key.public_key()

    def generate_ed25519_keys(self):
        self.ed25519_private_key = ed25519.Ed25519PrivateKey.generate()
        self.ed25519_public_key = self.ed25519_private_key.public_key()

    def derive_key_from_password(self, password: str, salt: bytes = None,
                                 iterations: int = DEFAULT_ITERATIONS) -> bytes:
        if salt is None:
            salt = secrets.token_bytes(32)

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=DEFAULT_AES_KEY_SIZE,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        return kdf.derive(password.encode())

    def generate_symmetric_key(self) -> bytes:
        return secrets.token_bytes(DEFAULT_AES_KEY_SIZE)

    def serialize_rsa_public_key(self) -> bytes:
        return self.rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def serialize_rsa_private_key(self, password: str = None) -> bytes:
        encryption = serialization.NoEncryption()
        if password:
            encryption = serialization.BestAvailableEncryption(password.encode()[:32])

        return self.rsa_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )

    def load_rsa_public_key(self, pem_data: bytes):
        self.rsa_public_key = serialization.load_pem_public_key(pem_data, backend=default_backend())

    def load_rsa_private_key(self, pem_data: bytes, password: str = None):
        self.rsa_private_key = serialization.load_pem_private_key(
            pem_data,
            password=password.encode() if password else None,
            backend=default_backend()
        )
        self.rsa_public_key = self.rsa_private_key.public_key()

    def get_key_fingerprint(self) -> str:
        if not self.rsa_public_key:
            return "No key"
        return hashlib.sha256(self.serialize_rsa_public_key()).hexdigest()
    
    def add_contact(self, name: str, public_key_pem: bytes):
        """Add a contact with their public key"""
        try:
            public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
            self.contacts[name] = {
                'public_key': public_key
            }
            return True
        except Exception as e:
            print(f"Error adding contact: {str(e)}")
            return False
    
    def get_contact_public_key(self, name: str):
        """Get a contact's public key"""
        return self.contacts.get(name, {}).get('public_key')
    
    def get_all_contacts(self) -> Dict[str, Any]:
        """Get all contacts"""
        return self.contacts

class CryptoEngine:
    """Cryptographic engine with encryption"""

    def __init__(self, key_manager: KeyManager):
        self.key_manager = key_manager
        self.algorithm = "AES-256-GCM"
        self.use_compression = True

    def set_algorithm(self, algorithm: str):
        self.algorithm = algorithm

    def set_compression(self, enabled: bool):
        self.use_compression = enabled

    def encrypt_text(self, text: str, password: str = None) -> EncryptedTextPackage:
        if not text:
            raise ValueError("Empty text")

        symmetric_key = self.key_manager.generate_symmetric_key()
        hmac_key = self.key_manager.generate_symmetric_key()
        encrypted_key = symmetric_key

        password_salt = b''
        password_hash = b''

        if password:
            password_salt = secrets.token_bytes(32)
            password_key = self.key_manager.derive_key_from_password(
                password, password_salt, DEFAULT_ITERATIONS
            )

            h = hashlib.sha256()
            h.update(password.encode())
            password_hash = h.digest()

            cipher = AESGCM(password_key)
            iv = secrets.token_bytes(12)
            encrypted_key = cipher.encrypt(iv, encrypted_key, None)
            encrypted_key = iv + encrypted_key

        text_bytes = text.encode('utf-8')

        if self.use_compression:
            try:
                compressed_data = zlib.compress(text_bytes, level=1)
            except:
                compressed_data = text_bytes
        else:
            compressed_data = text_bytes

        iv = secrets.token_bytes(12)
        cipher = AESGCM(symmetric_key)
        ciphertext = cipher.encrypt(iv, compressed_data, None)

        hmac_digest = hmac.new(
            hmac_key,
            encrypted_key + iv + ciphertext,
            hashlib.sha256
        ).digest()

        package = EncryptedTextPackage()
        package.algorithm = self.algorithm
        package.encrypted_key = encrypted_key
        package.iv = iv
        package.ciphertext = ciphertext
        package.hmac = hmac_digest
        package.hmac_key = hmac_key
        package.timestamp = datetime.now().isoformat()
        package.compressed = self.use_compression
        package.password_protected = bool(password)
        package.password_salt = password_salt
        package.password_hash = password_hash
        package.password_iterations = DEFAULT_ITERATIONS

        return package

    def decrypt_text(self, package: EncryptedTextPackage, password: str = None) -> str:
        if package.hmac and package.hmac_key:
            expected = hmac.new(
                package.hmac_key,
                package.encrypted_key + package.iv + package.ciphertext,
                hashlib.sha256
            ).digest()

            if not secrets.compare_digest(package.hmac, expected):
                raise ValueError("Data tampered")

        encrypted_key = package.encrypted_key

        if package.password_protected:
            if not password:
                raise ValueError("Password required")

            h = hashlib.sha256()
            h.update(password.encode())
            if not secrets.compare_digest(h.digest(), package.password_hash):
                raise ValueError("Wrong password")

            password_key = self.key_manager.derive_key_from_password(
                password, package.password_salt, package.password_iterations
            )

            iv = encrypted_key[:12]
            cipher = AESGCM(password_key)
            encrypted_key = cipher.decrypt(iv, encrypted_key[12:], None)

        cipher = AESGCM(encrypted_key)
        compressed = cipher.decrypt(package.iv, package.ciphertext, None)

        if package.compressed:
            try:
                text_bytes = zlib.decompress(compressed)
            except:
                text_bytes = compressed
        else:
            text_bytes = compressed

        return text_bytes.decode('utf-8', errors='replace')

# --- WORKER THREAD ---

class StealthWorker(QObject):
    """High-performance worker thread"""

    progress = pyqtSignal(int)
    finished = pyqtSignal(str, str)
    error = pyqtSignal(str)
    status = pyqtSignal(str)

    def __init__(self, crypto_engine: CryptoEngine):
        super().__init__()
        self.crypto = crypto_engine
        self.task_queue = queue.Queue()
        self._stop = False

    def hide_text(self, text: str, img_path: str, out_path: str, pwd: str = None):
        self.task_queue.put(('hide', text, img_path, out_path, pwd))

    def extract_text(self, img_path: str, pwd: str = None):
        self.task_queue.put(('extract', img_path, pwd))

    def stop(self):
        self._stop = True

    def run(self):
        while not self._stop:
            try:
                task = self.task_queue.get(timeout=0.1)
            except queue.Empty:
                continue

            try:
                if task[0] == 'hide':
                    _, text, img_path, out_path, pwd = task
                    self.status.emit("Encrypting...")

                    package = self.crypto.encrypt_text(text, password=pwd)
                    encrypted_json = json.dumps(package.to_dict())

                    self.status.emit("Hiding text...")
                    FastSteganographyEngine.hide_text_in_image(
                        img_path, encrypted_json, out_path,
                        lambda p: self.progress.emit(p) if not self._stop else None
                    )
                    self.finished.emit("success", f"Hidden: {out_path}")

                elif task[0] == 'extract':
                    _, img_path, pwd = task
                    self.status.emit("Extracting...")

                    encrypted_json = FastSteganographyEngine.extract_text_from_image(
                        img_path,
                        lambda p: self.progress.emit(p // 2) if not self._stop else None
                    )

                    self.status.emit("Decrypting...")
                    package = EncryptedTextPackage.from_dict(json.loads(encrypted_json))

                    if package.password_protected and not pwd:
                        raise ValueError("Password needed")

                    text = self.crypto.decrypt_text(package, password=pwd)
                    self.finished.emit("text_extracted", text)

            except Exception as e:
                self.error.emit(str(e))

# --- WEB VIEW WIDGET ---

class SimpleWebView(QWidget):
    """Simple web view widget for when QWebEngineView is not available"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.layout = QVBoxLayout(self)
        self.url_label = QLabel("URL: Not loaded")
        self.content = QTextEdit()
        self.content.setReadOnly(True)
        self.layout.addWidget(self.url_label)
        self.layout.addWidget(self.content)
        self.current_url = ""
    
    def setUrl(self, url):
        self.current_url = url.toString()
        self.url_label.setText(f"URL: {self.current_url}")
        # In a real implementation, you might use urllib to fetch the content
        self.content.setHtml(f"<html><body><h1>Web View Not Available</h1>"
                            f"<p>QWebEngineView is not installed.</p>"
                            f"<p>Current URL: {self.current_url}</p>"
                            f"<p>To install it, run: pip install PyQt5-WebEngine</p>"
                            f"</body></html>")
    
    def reload(self):
        self.setUrl(QUrl(self.current_url))
    
    def setHtml(self, html):
        self.content.setHtml(html)
    
    def loadFinished(self, success):
        # Dummy signal for compatibility
        pass

# --- ABOUT DIALOG ---

class AboutDialog(QDialog):
    """Dialog for application information"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("About OpenMaiL")
        self.setWindowIcon(create_app_icon())
        self.setGeometry(200, 200, 400, 300)
        
        layout = QVBoxLayout(self)
        
        # Logo and title
        header_layout = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setPixmap(create_app_icon().pixmap(64, 64))
        header_layout.addWidget(logo_label)
        
        title = QLabel("OmarAG")
        title.setStyleSheet("font-size: 24px; font-weight: bold;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        
        layout.addLayout(header_layout)
        
        # Close button
        button_layout = QHBoxLayout()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        button_layout.addStretch()
        button_layout.addWidget(close_btn)
        layout.addLayout(button_layout)

# --- AUTHENTICATION DIALOGS ---

class FirstTimeSetupDialog(QDialog):
    """Dialog for first-time setup of user account"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create New Account - OpenMaiL")
        self.setWindowIcon(create_app_icon())
        self.setGeometry(200, 200, 500, 450)
        
        layout = QVBoxLayout(self)
        
        # Logo and title
        header_layout = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setPixmap(create_app_icon().pixmap(48, 48))
        header_layout.addWidget(logo_label)
        
        title = QLabel("Create Your OpenMaiL Account")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        
        layout.addLayout(header_layout)
        
        # Form layout
        form_layout = QFormLayout()
        
        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Choose a username")
        self.email_input = QLineEdit()
        self.email_input.setPlaceholderText("Enter your email")
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Create a password")
        self.password_input.setEchoMode(QLineEdit.Password)
        self.confirm_password_input = QLineEdit()
        self.confirm_password_input.setPlaceholderText("Confirm your password")
        self.confirm_password_input.setEchoMode(QLineEdit.Password)
        
        form_layout.addRow("Username:", self.username_input)
        form_layout.addRow("Email:", self.email_input)
        form_layout.addRow("Password:", self.password_input)
        form_layout.addRow("Confirm Password:", self.confirm_password_input)
        
        layout.addLayout(form_layout)
        
        # Password requirements
        requirements = QLabel("Password must be at least 8 characters long")
        requirements.setStyleSheet("color: #888; font-size: 11px;")
        layout.addWidget(requirements)
        
        # Buttons
        button_layout = QHBoxLayout()
        create_btn = QPushButton("Create Account")
        create_btn.clicked.connect(self.create_account)
        create_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 10px; }")
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        
        button_layout.addWidget(create_btn)
        button_layout.addWidget(cancel_btn)
        layout.addLayout(button_layout)
        
        # Error label
        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: red;")
        layout.addWidget(self.error_label)
        
        self.user_data = None
    
    def create_account(self):
        """Create a new user account"""
        username = self.username_input.text().strip()
        email = self.email_input.text().strip()
        password = self.password_input.text()
        confirm_password = self.confirm_password_input.text()
        
        # Validate input
        if not username or not email or not password:
            self.error_label.setText("All fields are required")
            return
        
        if password != confirm_password:
            self.error_label.setText("Passwords do not match")
            return
        
        if len(password) < 8:
            self.error_label.setText("Password must be at least 8 characters")
            return
        
        if '@' not in email or '.' not in email:
            self.error_label.setText("Invalid email format")
            return
        
        try:
            # Create database manager and user
            db = DatabaseManager()
            user_id = db.create_user(username, email, password, None)
            
            # Store user data for return
            self.user_data = {
                'id': user_id,
                'username': username,
                'email': email
            }
            
            self.accept()
            
        except ValueError as e:
            self.error_label.setText(str(e))
        except Exception as e:
            self.error_label.setText(f"Error creating account: {str(e)}")

class LoginDialog(QDialog):
    """Dialog for user login"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Login to OpenMaiL")
        self.setWindowIcon(create_app_icon())
        self.setGeometry(200, 200, 400, 300)
        
        layout = QVBoxLayout(self)
        
        # Logo and title
        header_layout = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setPixmap(create_app_icon().pixmap(48, 48))
        header_layout.addWidget(logo_label)
        
        title = QLabel("Login to OpenMaiL")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        
        layout.addLayout(header_layout)
        
        # Form layout
        form_layout = QFormLayout()
        
        username_input = QLineEdit()
        username_input.setPlaceholderText("Username")
        password_input = QLineEdit()
        password_input.setPlaceholderText("Password")
        password_input.setEchoMode(QLineEdit.Password)
        
        form_layout.addRow("Username:", username_input)
        form_layout.addRow("Password:", password_input)
        
        layout.addLayout(form_layout)
        
        # Buttons
        button_layout = QVBoxLayout()
        login_btn = QPushButton("Login")
        login_btn.clicked.connect(lambda: self.try_login(username_input, password_input))
        login_btn.setStyleSheet("QPushButton { background-color: #2196F3; color: white; padding: 10px; }")
        
        create_account_btn = QPushButton("Create New Account")
        create_account_btn.clicked.connect(self.create_account)
        create_account_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 10px; }")
        
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        
        button_layout.addWidget(login_btn)
        button_layout.addWidget(create_account_btn)
        button_layout.addWidget(cancel_btn)
        layout.addLayout(button_layout)
        
        # Error label
        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: red;")
        layout.addWidget(self.error_label)
        
        self.user_data = None
    
    def try_login(self, username_input, password_input):
        """Try to login with provided credentials"""
        username = username_input.text().strip()
        password = password_input.text()
        
        if not username or not password:
            self.error_label.setText("Username and password are required")
            return
        
        db = DatabaseManager()
        user_data = db.authenticate_user(username, password)
        if user_data:
            self.user_data = user_data
            self.accept()
        else:
            self.error_label.setText("Invalid username or password")
    
    def create_account(self):
        """Open create account dialog"""
        dialog = FirstTimeSetupDialog(self)
        if dialog.exec_() == QDialog.Accepted and dialog.user_data:
            self.user_data = dialog.user_data
            self.accept()

# --- MAIN APPLICATION WINDOW ---

class MainWindow(QMainWindow):
    """Main application window"""

    def __init__(self):
        super().__init__()
        self.setWindowIcon(create_app_icon())

        self.key_manager = KeyManager()
        self.crypto_engine = None
        self.db = DatabaseManager()
        
        # Initialize worker thread
        self.worker_thread = QThread()
        self.worker = StealthWorker(None)  # Will be set after crypto_engine is created
        self.worker.moveToThread(self.worker_thread)

        self.worker.progress.connect(self.on_progress)
        self.worker.finished.connect(self.on_finished)
        self.worker.error.connect(self.on_error)
        self.worker.status.connect(self.on_status)

        self.worker_thread.started.connect(self.worker.run)
        self.worker_thread.start()

        self.stats = {'encrypted': 0, 'decrypted': 0, 'volume': 0}
        self.current_user = None
        self.chat_users = {}  # Store user information for chat
        self.current_chat_user = None  # Currently selected chat user

        self.init_ui()
        self.setWindowTitle("OpenMaiL")
        self.setGeometry(100, 100, 1000, 750)
        self.apply_dark_theme()
        
        # Show first-time setup dialog if needed
        self.show_first_time_setup()
        
        # Connect signals
        self.login_successful.connect(self.on_login_successful)

    login_successful = pyqtSignal(dict)

    def show_first_time_setup(self):
        """Show first-time setup dialog if no users exist"""
        # Check if there are any users in database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        conn.close()
        
        # Always show login dialog with create account option
        self.login_user()

    def login_user(self):
        """Show login dialog for existing users"""
        dialog = LoginDialog(self)
        if dialog.exec_() == QDialog.Accepted and dialog.user_data:
            self.current_user = dialog.user_data
            self.log_msg(f"Logged in as: {self.current_user['username']}")
            self.initialize_crypto_engine()
            self.login_successful.emit(self.current_user)
        else:
            # If user cancels login, exit the application
            sys.exit(0)

    def initialize_crypto_engine(self):
        """Initialize the crypto engine"""
        self.crypto_engine = CryptoEngine(self.key_manager)
        
        # Update worker with crypto engine
        self.worker.crypto = self.crypto_engine
        
        # Load all users for chat
        self.load_chat_users()

    def load_chat_users(self):
        """Load all users for chat functionality"""
        users = self.db.get_all_users()
        self.chat_users = {user['id']: user for user in users}

    def on_login_successful(self, user_data):
        """Handle successful login"""
        self.user_label.setText(f"User: {user_data['username']}")
        self.generate_keys()

    def init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        # Create menu bar
        menubar = self.menuBar()
        
        # About menu (changed from Help)
        about_menu = menubar.addMenu("About")
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about_dialog)
        about_menu.addAction(about_action)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.create_dashboard()
        self.create_text_tab()
        self.create_stego_tab()
        self.create_keys_tab()
        self.create_manage_account_tab()
        self.create_chat_tab()
        
        # Only create web view tab if the module is available
        if WEBENGINE_AVAILABLE:
            self.create_webview_tab()

        self.statusBar().showMessage("Ready")

    def show_about_dialog(self):
        """Show the about dialog"""
        dialog = AboutDialog(self)
        dialog.exec_()

    def create_dashboard(self):
        dashboard = QWidget()
        layout = QVBoxLayout(dashboard)

        # Header with logo and title
        header_layout = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setPixmap(create_app_icon().pixmap(48, 48))
        header_layout.addWidget(logo_label)

        title = QLabel("OpenMaiL Dashboard")
        title.setStyleSheet("font-size: 24px; font-weight: bold;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        layout.addLayout(header_layout)

        status = QGroupBox("Status")
        status_layout = QGridLayout(status)
        self.key_status = QLabel("Keys: Not Generated")
        self.algo_label = QLabel("Algorithm: AES-256-GCM")
        self.finger_label = QLabel("Fingerprint: -")
        self.user_label = QLabel("User: Not logged in")

        status_layout.addWidget(QLabel("Keys:"), 0, 0)
        status_layout.addWidget(self.key_status, 0, 1)
        status_layout.addWidget(QLabel("Algorithm:"), 1, 0)
        status_layout.addWidget(self.algo_label, 1, 1)
        status_layout.addWidget(QLabel("Fingerprint:"), 2, 0)
        status_layout.addWidget(self.finger_label, 2, 1)
        status_layout.addWidget(QLabel("User:"), 3, 0)
        status_layout.addWidget(self.user_label, 3, 1)
        layout.addWidget(status)

        log = QGroupBox("Activity Log")
        log_layout = QVBoxLayout(log)
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(200)
        log_layout.addWidget(self.log_view)
        layout.addWidget(log)

        stats = QGroupBox("Statistics")
        stats_layout = QGridLayout(stats)
        self.enc_label = QLabel("Encrypted: 0")
        self.dec_label = QLabel("Decrypted: 0")
        self.vol_label = QLabel("Volume: 0 KB")

        stats_layout.addWidget(self.enc_label, 0, 0)
        stats_layout.addWidget(self.dec_label, 0, 1)
        stats_layout.addWidget(self.vol_label, 1, 0, 1, 2)
        layout.addWidget(stats)

        layout.addStretch()
        self.tabs.addTab(dashboard, "Dashboard")

    def create_text_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        title = QLabel("Text Encryption")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(title)

        input_group = QGroupBox("Input")
        input_layout = QVBoxLayout(input_group)
        self.text_input = QTextEdit()
        self.text_input.setPlaceholderText("Enter text...")
        self.text_input.setMaximumHeight(120)
        input_layout.addWidget(self.text_input)
        layout.addWidget(input_group)

        pwd_group = QGroupBox("Password Protection")
        pwd_layout = QHBoxLayout(pwd_group)
        self.use_pwd_check = QCheckBox("Protect")
        self.use_pwd_check.stateChanged.connect(self.toggle_pwd)
        self.pwd_input = QLineEdit()
        self.pwd_input.setPlaceholderText("Password...")
        self.pwd_input.setEchoMode(QLineEdit.Password)
        self.pwd_input.setEnabled(False)
        pwd_layout.addWidget(self.use_pwd_check)
        pwd_layout.addWidget(self.pwd_input)
        layout.addWidget(pwd_group)

        # AI threat analysis
        threat_group = QGroupBox("AI Threat Analysis")
        threat_layout = QVBoxLayout(threat_group)
        self.threat_result = QLabel("Not analyzed")
        threat_layout.addWidget(self.threat_result)
        self.analyze_threat_btn = QPushButton("Analyze Text for Threats")
        self.analyze_threat_btn.clicked.connect(self.analyze_threat)
        threat_layout.addWidget(self.analyze_threat_btn)
        layout.addWidget(threat_group)

        btn_layout = QHBoxLayout()
        enc_btn = QPushButton("Encrypt")
        enc_btn.clicked.connect(self.encrypt_text)
        enc_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 10px; }")

        dec_btn = QPushButton("Decrypt")
        dec_btn.clicked.connect(self.decrypt_text)
        dec_btn.setStyleSheet("QPushButton { background-color: #2196F3; color: white; padding: 10px; }")

        btn_layout.addWidget(enc_btn)
        btn_layout.addWidget(dec_btn)
        layout.addLayout(btn_layout)

        output_group = QGroupBox("Output")
        output_layout = QVBoxLayout(output_group)
        self.text_output = QTextEdit()
        self.text_output.setReadOnly(True)
        self.text_output.setMaximumHeight(120)
        output_layout.addWidget(self.text_output)
        layout.addWidget(output_group)

        copy_btn = QPushButton("Copy to Clipboard")
        copy_btn.clicked.connect(self.copy_clipboard)
        layout.addWidget(copy_btn)
        layout.addStretch()
        self.tabs.addTab(tab, "Text")

    def create_stego_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        title = QLabel("Image Steganography")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(title)

        hide_group = QGroupBox("Hide Text")
        hide_layout = QGridLayout(hide_group)

        self.stego_text = QTextEdit()
        self.stego_text.setPlaceholderText("Text to hide...")
        self.stego_text.setMaximumHeight(80)
        hide_layout.addWidget(QLabel("Text:"), 0, 0)
        hide_layout.addWidget(self.stego_text, 0, 1, 1, 2)

        self.img_input = QLineEdit()
        self.img_input.setPlaceholderText("Image...")
        img_btn = QPushButton("Browse")
        img_btn.clicked.connect(self.browse_img)
        hide_layout.addWidget(QLabel("Image:"), 1, 0)
        hide_layout.addWidget(self.img_input, 1, 1)
        hide_layout.addWidget(img_btn, 1, 2)

        self.img_output = QLineEdit()
        self.img_output.setPlaceholderText("Output...")
        out_btn = QPushButton("Browse")
        out_btn.clicked.connect(self.browse_output)
        hide_layout.addWidget(QLabel("Output:"), 2, 0)
        hide_layout.addWidget(self.img_output, 2, 1)
        hide_layout.addWidget(out_btn, 2, 2)

        self.stego_pwd_check = QCheckBox("Protect")
        self.stego_pwd_check.stateChanged.connect(self.toggle_stego_pwd)
        self.stego_pwd = QLineEdit()
        self.stego_pwd.setPlaceholderText("Password...")
        self.stego_pwd.setEchoMode(QLineEdit.Password)
        self.stego_pwd.setEnabled(False)
        hide_layout.addWidget(self.stego_pwd_check, 3, 0)
        hide_layout.addWidget(self.stego_pwd, 3, 1, 1, 2)

        hide_btn = QPushButton("Hide Text")
        hide_btn.clicked.connect(self.hide_text_action)
        hide_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 10px; }")
        hide_layout.addWidget(hide_btn, 4, 0, 1, 3)

        layout.addWidget(hide_group)

        extract_group = QGroupBox("Extract Text")
        extract_layout = QGridLayout(extract_group)

        self.extract_img = QLineEdit()
        self.extract_img.setPlaceholderText("Image...")
        extract_btn = QPushButton("Browse")
        extract_btn.clicked.connect(self.browse_extract)
        extract_layout.addWidget(QLabel("Image:"), 0, 0)
        extract_layout.addWidget(self.extract_img, 0, 1)
        extract_layout.addWidget(extract_btn, 0, 2)

        ext_btn = QPushButton("Extract")
        ext_btn.clicked.connect(self.extract_action)
        ext_btn.setStyleSheet("QPushButton { background-color: #2196F3; color: white; padding: 10px; }")
        extract_layout.addWidget(ext_btn, 1, 0, 1, 3)

        layout.addWidget(extract_group)

        info = QGroupBox("Info")
        info_layout = QVBoxLayout(info)
        self.stego_info = QLabel("Capacity: -")
        self.stego_info.setWordWrap(True)
        info_layout.addWidget(self.stego_info)
        layout.addWidget(info)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        layout.addStretch()
        self.tabs.addTab(tab, "Steganography")

    def create_keys_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        title = QLabel("Keys")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(title)

        gen_group = QGroupBox("Generation")
        gen_layout = QVBoxLayout(gen_group)
        gen_btn = QPushButton("Generate Keys")
        gen_btn.clicked.connect(self.generate_keys)
        gen_btn.setStyleSheet("QPushButton { background-color: #FF9800; color: white; padding: 10px; }")
        gen_layout.addWidget(gen_btn)

        key_info = QGroupBox("Info")
        key_info_layout = QGridLayout(key_info)
        self.finger_display = QLabel("Fingerprint: -")
        self.algo_display = QLabel("Algorithm: RSA-2048")
        self.created_display = QLabel("Created: -")
        key_info_layout.addWidget(self.finger_display, 0, 0, 1, 2)
        key_info_layout.addWidget(self.algo_display, 1, 0, 1, 2)
        key_info_layout.addWidget(self.created_display, 2, 0, 1, 2)
        gen_layout.addWidget(key_info)

        layout.addWidget(gen_group)

        export_group = QGroupBox("Export/Import")
        export_layout = QGridLayout(export_group)

        export_layout.addWidget(QLabel("Public:"), 0, 0)
        pub_exp = QPushButton("Export")
        pub_exp.clicked.connect(self.export_pub_key)
        export_layout.addWidget(pub_exp, 0, 1)

        export_layout.addWidget(QLabel("Private:"), 1, 0)
        priv_exp = QPushButton("Export")
        priv_exp.clicked.connect(self.export_priv_key)
        export_layout.addWidget(priv_exp, 1, 1)

        export_layout.addWidget(QLabel("Import Public:"), 2, 0)
        pub_imp = QPushButton("Import")
        pub_imp.clicked.connect(self.import_pub_key)
        export_layout.addWidget(pub_imp, 2, 1)

        export_layout.addWidget(QLabel("Import Private:"), 3, 0)
        priv_imp = QPushButton("Import")
        priv_imp.clicked.connect(self.import_priv_key)
        export_layout.addWidget(priv_imp, 3, 1)

        layout.addWidget(export_group)
        layout.addStretch()
        self.tabs.addTab(tab, "Keys")

    def create_manage_account_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        title = QLabel("Manage Account")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(title)

        # Account info
        info_group = QGroupBox("Account Information")
        info_layout = QFormLayout(info_group)
        
        self.account_username = QLabel("Not logged in")
        self.account_email = QLabel("Not logged in")
        self.account_created = QLabel("Not logged in")
        
        info_layout.addRow("Username:", self.account_username)
        info_layout.addRow("Email:", self.account_email)
        info_layout.addRow("Account Created:", self.account_created)
        
        layout.addWidget(info_group)

        # Update account
        update_group = QGroupBox("Update Account")
        update_layout = QFormLayout(update_group)
        
        self.update_username = QLineEdit()
        self.update_email = QLineEdit()
        self.update_password = QLineEdit()
        self.update_password.setEchoMode(QLineEdit.Password)
        self.update_confirm_password = QLineEdit()
        self.update_confirm_password.setEchoMode(QLineEdit.Password)
        
        update_layout.addRow("New Username:", self.update_username)
        update_layout.addRow("New Email:", self.update_email)
        update_layout.addRow("New Password:", self.update_password)
        update_layout.addRow("Confirm Password:", self.update_confirm_password)
        
        layout.addWidget(update_group)

        # Buttons
        button_layout = QHBoxLayout()
        update_btn = QPushButton("Update Account")
        update_btn.clicked.connect(self.update_account)
        update_btn.setStyleSheet("QPushButton { background-color: #2196F3; color: white; padding: 10px; }")
        
        delete_btn = QPushButton("Delete Account")
        delete_btn.clicked.connect(self.delete_account)
        delete_btn.setStyleSheet("QPushButton { background-color: #f44336; color: white; padding: 10px; }")
        
        logout_btn = QPushButton("Logout")
        logout_btn.clicked.connect(self.logout)
        logout_btn.setStyleSheet("QPushButton { background-color: #9E9E9E; color: black; padding: 10px; }")
        
        button_layout.addWidget(update_btn)
        button_layout.addWidget(delete_btn)
        button_layout.addWidget(logout_btn)
        layout.addLayout(button_layout)

        layout.addStretch()
        self.tabs.addTab(tab, "Manage Account")

    def create_chat_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        title = QLabel("Chat")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(title)

        # Chat user selection
        user_group = QGroupBox("Chat With")
        user_layout = QHBoxLayout(user_group)
        
        self.chat_user_combo = QComboBox()
        self.chat_user_combo.currentIndexChanged.connect(self.load_chat_history)
        refresh_users_btn = QPushButton("Refresh Users")
        refresh_users_btn.clicked.connect(self.refresh_chat_users)
        
        # Add contact button
        add_contact_btn = QPushButton("Add Contact")
        add_contact_btn.clicked.connect(self.add_contact_dialog)
        add_contact_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 8px; }")
        
        user_layout.addWidget(QLabel("Select User:"))
        user_layout.addWidget(self.chat_user_combo)
        user_layout.addWidget(refresh_users_btn)
        user_layout.addWidget(add_contact_btn)
        
        layout.addWidget(user_group)

        # Chat messages
        chat_group = QGroupBox("Messages")
        chat_layout = QVBoxLayout(chat_group)
        
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        chat_layout.addWidget(self.chat_display)
        
        # Message input
        input_layout = QHBoxLayout()
        self.chat_input = QLineEdit()
        self.chat_input.setPlaceholderText("Type a message...")
        self.chat_input.returnPressed.connect(self.send_chat_message)
        
        send_btn = QPushButton("Send")
        send_btn.clicked.connect(self.send_chat_message)
        
        input_layout.addWidget(self.chat_input)
        input_layout.addWidget(send_btn)
        
        chat_layout.addLayout(input_layout)
        
        layout.addWidget(chat_group)
        layout.addStretch()
        self.tabs.addTab(tab, "Chat")

    def create_webview_tab(self):
        """Create a new tab with a full web browser view"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Navigation bar
        nav_layout = QHBoxLayout()
        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText("Enter URL and press Enter...")
        self.url_bar.returnPressed.connect(self.navigate_to_url)

        go_btn = QPushButton("Go")
        go_btn.clicked.connect(self.navigate_to_url)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_webview)

        nav_layout.addWidget(QLabel("URL:"))
        nav_layout.addWidget(self.url_bar)
        nav_layout.addWidget(go_btn)
        nav_layout.addWidget(refresh_btn)

        layout.addLayout(nav_layout)

        # Web view
        if WEBENGINE_AVAILABLE:
            self.web_view = QWebEngineView()
        else:
            self.web_view = SimpleWebView()
        
        # Load a default page
        self.web_view.setUrl(QUrl("https://www.google.com"))
        layout.addWidget(self.web_view)

        self.tabs.addTab(tab, "Web View")

    def apply_dark_theme(self):
        dark_style = """
        QMainWindow { background-color: #2b2b2b; color: #ffffff; }
        QWidget { background-color: #2b2b2b; color: #ffffff; }
        QTabWidget::pane { border: 1px solid #555; background-color: #2b2b2b; }
        QTabBar::tab { background-color: #3c3c3c; color: #ffffff; padding: 8px 16px; }
        QTabBar::tab:selected { background-color: #4a4a4a; }
        QGroupBox { border: 2px solid #555; border-radius: 5px; margin-top: 10px; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; }
        QPushButton { background-color: #4a4a4a; border: 1px solid #555; padding: 8px; border-radius: 3px; }
        QPushButton:hover { background-color: #5a5a5a; }
        QLineEdit, QTextEdit { background-color: #3c3c3c; border: 1px solid #555; padding: 5px; border-radius: 3px; }
        QProgressBar { border: 1px solid #555; border-radius: 3px; }
        QProgressBar::chunk { background-color: #4CAF50; }
        QCheckBox { spacing: 5px; }
        QComboBox { background-color: #3c3c3c; border: 1px solid #555; padding: 5px; border-radius: 3px; }
        QWebEngineView { background-color: #3c3c3c; border: 1px solid #555; }
        QListWidget { background-color: #3c3c3c; border: 1px solid #555; padding: 5px; border-radius: 3px; }
        QListWidget::item { padding: 5px; }
        QListWidget::item:selected { background-color: #4a4a4a; }
        """
        self.setStyleSheet(dark_style)

    def generate_keys(self):
        try:
            self.key_manager.generate_rsa_keys()
            self.key_manager.generate_ed25519_keys()

            finger = self.key_manager.get_key_fingerprint()
            self.key_status.setText("Keys: Generated")
            self.finger_label.setText(f"Fingerprint: {finger[:16]}...")
            self.finger_display.setText(f"Fingerprint: {finger}")
            self.created_display.setText(f"Created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

            self.log_msg("Keys generated successfully")
        except Exception as e:
            self.log_msg(f"Key generation failed: {str(e)}")
            QMessageBox.critical(self, "Error", f"Failed: {str(e)}")

    def toggle_pwd(self, state):
        self.pwd_input.setEnabled(state == Qt.Checked)
        if state != Qt.Checked:
            self.pwd_input.clear()

    def toggle_stego_pwd(self, state):
        self.stego_pwd.setEnabled(state == Qt.Checked)
        if state != Qt.Checked:
            self.stego_pwd.clear()

    def update_stego_info(self):
        path = self.img_input.text()
        if path and os.path.exists(path):
            try:
                cap = FastSteganographyEngine.calculate_max_text_capacity(path)
                self.stego_info.setText(
                    f"Capacity: {cap} bytes ({cap / 1024:.2f} KB)\n"
                    f"Recommended: PNG format"
                )
            except:
                self.stego_info.setText("Capacity: Error")
        else:
            self.stego_info.setText("Capacity: -")

    def browse_img(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Image", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if path:
            self.img_input.setText(path)
            self.update_stego_info()

    def browse_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Output Image", "", "PNG (*.png);;JPEG (*.jpg);;All (*)")
        if path:
            self.img_output.setText(path)

    def browse_extract(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Image", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if path:
            self.extract_img.setText(path)

    def analyze_threat(self):
        text = self.text_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "Warning", "Please enter text to analyze")
            return
        
        try:
            # Create AI threat detector
            ai_detector = AIThreatDetector(
                model_path='/models/threat_detector_2050.pt',
                sensitivity=0.95
            )
            
            result = ai_detector.analyze(text)
            threat_score = result['threat_score']
            is_threat = result['is_threat']
            
            self.threat_result.setText(f"Threat Score: {threat_score:.2f} - {'THREAT DETECTED' if is_threat else 'Safe'}")
            
            if is_threat:
                self.threat_result.setStyleSheet("color: red;")
            else:
                self.threat_result.setStyleSheet("color: green;")
                
            self.log_msg(f"AI threat analysis completed: {'Threat detected' if is_threat else 'Safe'}")
            
        except Exception as e:
            self.log_msg(f"Threat analysis failed: {str(e)}")
            QMessageBox.critical(self, "Error", f"Failed: {str(e)}")

    def encrypt_text(self):
        if not self.crypto_engine:
            QMessageBox.warning(self, "Warning", "Crypto engine not initialized")
            return
            
        text = self.text_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "Warning", "Enter text")
            return

        pwd = None
        if self.use_pwd_check.isChecked():
            pwd = self.pwd_input.text()
            if not pwd:
                QMessageBox.warning(self, "Warning", "Enter password")
                return
            if len(pwd) < 8:
                QMessageBox.warning(self, "Warning", "Min 8 characters")
                return

        self.stats['volume'] += len(text) / 1024
        self.vol_label.setText(f"Volume: {self.stats['volume']:.2f} KB")

        try:
            pkg = self.crypto_engine.encrypt_text(text, password=pwd)
            encrypted = base64.b64encode(json.dumps(pkg.to_dict()).encode()).decode()
            self.text_output.setText(encrypted)

            # Store encrypted data in database
            if self.current_user:
                self.db.store_app_data(
                    user_id=self.current_user['id'],
                    data_type="text_encryption",
                    data_content=encrypted,
                    data_hash=pkg.data_hash
                )

            self.stats['encrypted'] += 1
            self.enc_label.setText(f"Encrypted: {self.stats['encrypted']}")
            self.log_msg("Text encrypted")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Encryption failed: {str(e)}")

    def decrypt_text(self):
        if not self.crypto_engine:
            QMessageBox.warning(self, "Warning", "Crypto engine not initialized")
            return
            
        text = self.text_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "Warning", "Enter encrypted text")
            return

        try:
            data = base64.b64decode(text.encode())
            pkg = EncryptedTextPackage.from_dict(json.loads(data.decode()))

            pwd = None
            if pkg.password_protected:
                pwd, ok = QInputDialog.getText(self, "Password", "Enter:", QLineEdit.Password)
                if not ok or not pwd:
                    return

            decrypted = self.crypto_engine.decrypt_text(pkg, password=pwd)
            self.text_output.setText(decrypted)

            self.stats['decrypted'] += 1
            self.dec_label.setText(f"Decrypted: {self.stats['decrypted']}")
            self.log_msg("Text decrypted")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Decryption failed: {str(e)}")

    def copy_clipboard(self):
        text = self.text_output.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            self.log_msg("Copied to clipboard")

    def hide_text_action(self):
        if not self.crypto_engine:
            QMessageBox.warning(self, "Warning", "Crypto engine not initialized")
            return
            
        text = self.stego_text.toPlainText()
        if not text:
            QMessageBox.warning(self, "Warning", "Enter text")
            return

        img_path = self.img_input.text()
        out_path = self.img_output.text()

        if not img_path or not out_path:
            QMessageBox.warning(self, "Warning", "Select images")
            return

        pwd = None
        if self.stego_pwd_check.isChecked():
            pwd = self.stego_pwd.text()
            if not pwd:
                QMessageBox.warning(self, "Warning", "Enter password")
                return

        self.stats['volume'] += len(text) / 1024
        self.vol_label.setText(f"Volume: {self.stats['volume']:.2f} KB")

        self.progress.setVisible(True)
        self.progress.setValue(0)

        # Disable all tabs to prevent interference
        for i in range(self.tabs.count()):
            self.tabs.widget(i).setEnabled(False)

        # Update worker with crypto engine
        self.worker.crypto = self.crypto_engine

        self.worker.hide_text(text, img_path, out_path, pwd)

    def extract_action(self):
        img_path = self.extract_img.text()

        if not img_path:
            QMessageBox.warning(self, "Warning", "Select image")
            return

        try:
            encrypted_json = FastSteganographyEngine.extract_text_from_image(img_path)
            pkg = EncryptedTextPackage.from_dict(json.loads(encrypted_json))

            pwd = None
            if pkg.password_protected:
                pwd, ok = QInputDialog.getText(self, "Password", "Enter:", QLineEdit.Password)
                if not ok or not pwd:
                    return

            self.progress.setVisible(True)
            self.progress.setValue(0)

            # Disable all tabs
            for i in range(self.tabs.count()):
                self.tabs.widget(i).setEnabled(False)

            # Update worker with crypto engine
            self.worker.crypto = self.crypto_engine

            self.worker.extract_text(img_path, pwd)
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed: {str(e)}")

    def update_account(self):
        """Update user account information"""
        if not self.current_user:
            QMessageBox.warning(self, "Warning", "You must be logged in to update your account")
            return
        
        username = self.update_username.text().strip()
        email = self.update_email.text().strip()
        password = self.update_password.text()
        confirm_password = self.update_confirm_password.text()
        
        # Validate input
        if not username and not email and not password:
            QMessageBox.warning(self, "Warning", "At least one field must be filled")
            return
        
        if password and password != confirm_password:
            QMessageBox.warning(self, "Warning", "Passwords do not match")
            return
        
        if password and len(password) < 8:
            QMessageBox.warning(self, "Warning", "Password must be at least 8 characters")
            return
        
        try:
            if self.db.update_user(self.current_user['id'], username, email, password):
                QMessageBox.information(self, "Success", "Account updated successfully")
                
                # Refresh current user data
                if username:
                    self.current_user['username'] = username
                if email:
                    self.current_user['email'] = email
                
                # Update display
                self.account_username.setText(self.current_user['username'])
                self.account_email.setText(self.current_user['email'])
                
                self.log_msg("Account updated successfully")
            else:
                QMessageBox.warning(self, "Warning", "Failed to update account")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to update account: {str(e)}")

    def delete_account(self):
        """Delete user account"""
        if not self.current_user:
            QMessageBox.warning(self, "Warning", "You must be logged in to delete your account")
            return
        
        reply = QMessageBox.question(
            self, "Confirm Delete", 
            "Are you sure you want to delete your account?\n\n"
            "This action cannot be undone and will delete all your data.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            try:
                if self.db.delete_user(self.current_user['id']):
                    QMessageBox.information(self, "Success", "Account deleted successfully")
                    self.logout()
                else:
                    QMessageBox.warning(self, "Warning", "Failed to delete account")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to delete account: {str(e)}")

    def logout(self):
        """Logout current user"""
        reply = QMessageBox.question(
            self, "Confirm Logout", 
            "Are you sure you want to logout?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            self.current_user = None
            self.login_user()

    def refresh_chat_users(self):
        """Refresh the list of chat users"""
        self.load_chat_users()
        
        # Update combo box
        self.chat_user_combo.clear()
        for user_id, user_data in self.chat_users.items():
            if user_id != self.current_user['id']:
                self.chat_user_combo.addItem(user_data['username'], user_id)

    def load_chat_history(self):
        """Load chat history with selected user"""
        current_index = self.chat_user_combo.currentIndex()
        if current_index < 0:
            return
        
        other_user_id = self.chat_user_combo.itemData(current_index)
        if not other_user_id:
            return
        
        self.current_chat_user = other_user_id
        
        # Get messages
        messages = self.db.get_chat_messages(self.current_user['id'], other_user_id)
        
        # Display messages
        self.chat_display.clear()
        for msg in messages:
            try:
                timestamp = datetime.fromisoformat(msg['timestamp']).strftime("%H:%M:%S")
            except (ValueError, TypeError):
                # If timestamp is invalid, use current time
                timestamp = datetime.now().strftime("%H:%M:%S")
            
            self.chat_display.append(f"[{timestamp}] {msg['sender']}: {msg['message']}")

    def add_contact_dialog(self):
        """Open dialog to add a new contact by email"""
        if not self.current_user:
            QMessageBox.warning(self, "Warning", "You must be logged in to add contacts")
            return
        
        dialog = QDialog(self)
        dialog.setWindowTitle("Add Contact")
        dialog.setGeometry(200, 200, 400, 200)
        
        layout = QVBoxLayout(dialog)
        
        # Title
        title = QLabel("Add Contact by Email")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)
        
        # Form layout
        form_layout = QFormLayout()
        
        contact_email_input = QLineEdit()
        contact_email_input.setPlaceholderText("Enter email address")
        
        form_layout.addRow("Email:", contact_email_input)
        layout.addLayout(form_layout)
        
        # Buttons
        button_layout = QHBoxLayout()
        add_btn = QPushButton("Add Contact")
        add_btn.clicked.connect(lambda: self.process_add_contact(contact_email_input.text(), dialog))
        add_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 10px; }")
        
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(dialog.reject)
        
        button_layout.addWidget(add_btn)
        button_layout.addWidget(cancel_btn)
        layout.addLayout(button_layout)
        
        # Error label
        error_label = QLabel("")
        error_label.setStyleSheet("color: red;")
        layout.addWidget(error_label)
        
        # Define the function to process adding a contact
        def process_add_contact(email, parent_dialog):
            if not email:
                error_label.setText("Email is required")
                return
            
            if '@' not in email or '.' not in email:
                error_label.setText("Invalid email format")
                return
            
            # Check if user exists
            user_data = self.db.get_user_by_email(email)
            if not user_data:
                error_label.setText("User with this email does not exist")
                return
            
            # Add to contacts
            contact_id = self.db.add_contact(
                self.current_user['id'],
                user_data['username'],
                email,
                user_data['id']
            )
            
            if contact_id > 0:
                QMessageBox.information(self, "Success", f"Contact added: {email}")
                parent_dialog.accept()
            else:
                error_label.setText("Failed to add contact")
        
        # Make the function accessible as a method
        self.process_add_contact = process_add_contact
        
        dialog.exec_()

    def send_chat_message(self):
        """Send a chat message"""
        message = self.chat_input.text().strip()
        if not message:
            return
        
        if not self.current_chat_user:
            QMessageBox.warning(self, "Warning", "Please select a user to chat with")
            return
        
        try:
            # Store message
            self.db.store_chat_message(self.current_user['id'], self.current_chat_user, message)
            
            # Display message
            timestamp = datetime.now().strftime("%H:%M:%S")
            self.chat_display.append(f"[{timestamp}] You: {message}")
            
            # Clear input
            self.chat_input.clear()
            
            self.log_msg(f"Message sent to user {self.current_chat_user}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to send message: {str(e)}")

    def navigate_to_url(self):
        """Navigate to the URL entered in the URL bar"""
        url = self.url_bar.text().strip()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        self.web_view.setUrl(QUrl(url))
        self.log_msg(f"Navigating to: {url}")

    def refresh_webview(self):
        """Refresh the current page in the web view"""
        self.web_view.reload()
        self.log_msg("Web view refreshed.")

    def export_pub_key(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export", "", "PEM (*.pem)")
        if path:
            try:
                with open(path, 'wb') as f:
                    f.write(self.key_manager.serialize_rsa_public_key())
                self.log_msg("Public key exported")
            except Exception as e:
                QMessageBox.critical(self, "Error", str(e))

    def export_priv_key(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export", "", "PEM (*.pem)")
        if path:
            pwd, ok = QInputDialog.getText(self, "Password", "Enter (optional):", QLineEdit.Password)
            if ok:
                try:
                    with open(path, 'wb') as f:
                        f.write(self.key_manager.serialize_rsa_private_key(pwd if pwd else None))
                    self.log_msg("Private key exported")
                except Exception as e:
                    QMessageBox.critical(self, "Error", str(e))

    def import_pub_key(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import", "", "PEM (*.pem)")
        if path:
            try:
                with open(path, 'rb') as f:
                    self.key_manager.load_rsa_public_key(f.read())
                self.log_msg("Public key imported")
            except Exception as e:
                QMessageBox.critical(self, "Error", str(e))

    def import_priv_key(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import", "", "PEM (*.pem)")
        if path:
            pwd, ok = QInputDialog.getText(self, "Password", "Enter (if any):", QLineEdit.Password)
            if ok:
                try:
                    with open(path, 'rb') as f:
                        self.key_manager.load_rsa_private_key(f.read(), pwd if pwd else None)
                    self.log_msg("Private key imported")
                except Exception as e:
                    QMessageBox.critical(self, "Error", str(e))

    def on_progress(self, value):
        self.progress.setValue(value)

    def on_finished(self, status, message):
        self.progress.setVisible(False)

        # Re-enable all tabs
        for i in range(self.tabs.count()):
            self.tabs.widget(i).setEnabled(True)

        if status == "success":
            self.log_msg(message)
            QMessageBox.information(self, "Success", message)
            self.stats['encrypted'] += 1
            self.enc_label.setText(f"Encrypted: {self.stats['encrypted']}")
        elif status == "text_extracted":
            dialog = QDialog(self)
            dialog.setWindowTitle("Extracted")
            dialog.setGeometry(200, 200, 600, 400)

            layout = QVBoxLayout(dialog)

            text_edit = QTextEdit()
            text_edit.setPlainText(message)
            text_edit.setReadOnly(True)
            layout.addWidget(text_edit)

            btn_layout = QHBoxLayout()
            copy_btn = QPushButton("Copy")
            copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(message))
            save_btn = QPushButton("Save")
            save_btn.clicked.connect(lambda: self.save_extracted(message))
            close_btn = QPushButton("Close")
            close_btn.clicked.connect(dialog.accept)

            btn_layout.addWidget(copy_btn)
            btn_layout.addWidget(save_btn)
            btn_layout.addWidget(close_btn)
            layout.addLayout(btn_layout)

            dialog.exec_()

            self.log_msg("Text extracted")
            self.stats['decrypted'] += 1
            self.dec_label.setText(f"Decrypted: {self.stats['decrypted']}")

    def save_extracted(self, text):
        path, _ = QFileDialog.getSaveFileName(self, "Save", "", "Text (*.txt);;All (*)")
        if path:
            try:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(text)
                self.log_msg(f"Saved: {path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", str(e))

    def on_error(self, error):
        self.progress.setVisible(False)

        # Re-enable all tabs
        for i in range(self.tabs.count()):
            self.tabs.widget(i).setEnabled(True)

        self.log_msg(f"Error: {error}")
        QMessageBox.critical(self, "Error", error)

    def on_status(self, status):
        self.statusBar().showMessage(status)

    def log_msg(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_view.append(f"[{ts}] {msg}")
        scrollbar = self.log_view.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def closeEvent(self, event):
        self.worker.stop()
        self.worker_thread.quit()
        self.worker_thread.wait()
        event.accept()

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("OpenMaiL")
    app.setApplicationVersion("5.0")
    app.setOrganizationName("OmarAG Development")
    app.setWindowIcon(create_app_icon())

    window = MainWindow()
    window.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()