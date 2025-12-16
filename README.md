# Cryptobridge
Cryptobridge
import os
import re
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, jsonify, request, session
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer

from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt, decode_token
)

# =============================
# APP CONFIGURATION
# =============================
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///barbing_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'super-jwt-secret')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=2)
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = timedelta(days=7)
app.config['UPLOAD_FOLDER'] = os.path.join(os.getcwd(), 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5MB max

# Flask-Mail settings (use Mailtrap or production SMTP)
app.config.update(
    MAIL_SERVER=os.getenv('MAIL_SERVER', 'smtp.mailtrap.io'),
    MAIL_PORT=int(os.getenv('MAIL_PORT', 587)),
    MAIL_USE_TLS=os.getenv('MAIL_USE_TLS', 'True').lower() in ('true', '1', 'yes'),
    MAIL_USERNAME=os.getenv('MAIL_USERNAME', ''),
    MAIL_PASSWORD=os.getenv('MAIL_PASSWORD', ''),
    MAIL_DEFAULT_SENDER=os.getenv('MAIL_DEFAULT_SENDER', 'no-reply@barbingapp.com'),
)

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# =============================
# INITIALIZE EXTENSIONS
# =============================
db = SQLAlchemy(app)
login_manager = LoginManager(app)
jwt = JWTManager(app)
mail = Mail(app)
CORS(app)
ts = URLSafeTimedSerializer(app.config['SECRET_KEY'])
FRONTEND_URL = os.getenv('FRONTEND_URL', 'http://localhost:3000')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}

# =============================
# HELPER FUNCTIONS
# =============================
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# Token helpers for email verification and password reset
def generate_confirmation_token(email):
    return ts.dumps(email, salt='email-confirm')

def confirm_token(token, expiration=86400):
    try:
        email = ts.loads(token, salt='email-confirm', max_age=expiration)
    except Exception:
        return False
    return email

def generate_password_reset_token(email):
    return ts.dumps(email, salt='password-reset')

def confirm_password_reset_token(token, expiration=3600):
    try:
        email = ts.loads(token, salt='password-reset', max_age=expiration)
    except Exception:
        return False
    return email

def send_email(subject, recipients, body, html=None):
    msg = Message(subject, recipients=recipients, body=body, html=html)
    mail.send(msg)

# Hybrid authentication decorator
blacklist = set()
def hybrid_auth_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if current_user.is_authenticated:
            return f(*args, **kwargs)
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
            try:
                decoded = decode_token(token)
                jti = decoded.get("jti")
                if jti in blacklist:
                    return jsonify({"error": "Token revoked"}), 401
                user_id = decoded["sub"]
                user = User.query.get(user_id)
                if user:
                    return f(*args, **kwargs)
            except Exception:
                return jsonify({"error": "Invalid or expired token"}), 401
        return jsonify({"error": "Authentication required"}), 401
    return decorated

@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    return jwt_payload["jti"] in blacklist

# =============================
# DATABASE MODELS
# =============================
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), nullable=False, unique=True)
    password_hash = db.Column(db.String(256), nullable=False)
    is_barber = db.Column(db.Boolean, default=False)
    email_confirmed = db.Column(db.Boolean, default=False)
    confirmed_on = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class BarberProfile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    specialty = db.Column(db.String(200))
    pricing = db.Column(db.Float)
    availability = db.Column(db.String(200))
    portfolio_image = db.Column(db.String(300))
    rating = db.Column(db.Float, default=0.0)  # Average rating
    rating_count = db.Column(db.Integer, default=0)

class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    barber_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    service = db.Column(db.String(200))
    appointment_time = db.Column(db.DateTime, nullable=False)
    status = db.Column(db.String(50), default="Pending")
    payment_status = db.Column(db.String(50), default="Unpaid")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Rating(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    barber_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    score = db.Column(db.Integer, nullable=False)  # 1-5
    comment = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# =============================
# LOGIN MANAGER
# =============================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# =============================
# ROUTES
# =============================

@app.route('/')
def index():
    return jsonify({"message": "Barbing App Backend Running!"})

# -----------------------------
# AUTH ROUTES
# -----------------------------
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    is_barber = data.get('is_barber', False)

    if not username or not email or not password:
        return jsonify({"error": "Missing required fields"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already exists"}), 400

    user = User(username=username, email=email, is_barber=is_barber)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    # Send verification email
    token = generate_confirmation_token(email)
    confirm_url = f"{FRONTEND_URL}/verify-email/{token}"
    body = f"Hi {username},\nPlease verify your email: {confirm_url}"
    html = f"<p>Hi {username},</p><p>Please verify your email: <a href='{confirm_url}'>Verify Email</a></p>"
    send_email("Confirm your email", [email], body, html)

    return jsonify({"message": "User registered. Verification email sent."}), 201

@app.route('/verify/<token>', methods=['GET'])
def verify_email(token):
    email = confirm_token(token)
    if not email:
        return jsonify({"error": "Invalid or expired token"}), 400
    user = User.query.filter_by(email=email).first_or_404()
    if user.email_confirmed:
        return jsonify({"message": "Already verified"}), 200
    user.email_confirmed = True
    user.confirmed_on = datetime.utcnow()
    db.session.commit()
    return jsonify({"message": "Email verified successfully"}), 200

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    login_user(user)
    access_token = create_access_token(identity=user.id)
    refresh_token = create_refresh_token(identity=user.id)
    return jsonify({
        "message": "Login successful",
        "user": {"id": user.id, "username": user.username, "is_barber": user.is_barber},
        "access_token": access_token,
        "refresh_token": refresh_token
    })

@app.route('/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh():
    user_id = get_jwt_identity()
    new_token = create_access_token(identity=user_id)
    return jsonify({"access_token": new_token})

@app.route('/logout', methods=['POST'])
@jwt_required()
def logout():
    jti = get_jwt()["jti"]
    blacklist.add(jti)
    logout_user()
    session.clear()
    return jsonify({"message": "Logged out successfully"}), 200

@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json()
    email = data.get('email')
