import os
import secrets
import pyotp
import qrcode
import io
import base64
import hashlib
import hmac
from datetime import datetime, timedelta
from flask import Flask, render_template_string, request, redirect, url_for, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

# Load secret key from .env file
load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'fallback-dev-key') 
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///eligiblestamp.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Set up cookies so they are secure
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30) 

UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024 # Max 5MB
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf'}

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Database tables
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(150), nullable=False)
    role = db.Column(db.String(50), nullable=False, default='student')
    irp_filename = db.Column(db.String(200), nullable=True) 
    irp_hash = db.Column(db.String(64), nullable=True) # NEW: Proof of IRP
    is_verified = db.Column(db.Boolean, default=False) 
    share_token = db.Column(db.String(100), unique=True, nullable=True)
    token_expiry = db.Column(db.DateTime, nullable=True)
    mfa_secret = db.Column(db.String(32), nullable=True)
    link_employer_email = db.Column(db.String(150), nullable=True)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_email = db.Column(db.String(150), nullable=False)
    action = db.Column(db.String(200), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    previous_hash = db.Column(db.String(64), nullable=False)
    current_hash = db.Column(db.String(64), nullable=False)

class WorkHours(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_email = db.Column(db.String(150), nullable=False)
    employer_email = db.Column(db.String(150), nullable=False)
    hours = db.Column(db.Integer, nullable=False)
    date_logged = db.Column(db.DateTime, default=datetime.utcnow)

def add_audit_log(actor_email, action):
    last_log = AuditLog.query.order_by(AuditLog.id.desc()).first()
    previous_hash = last_log.current_hash if last_log else "GENESIS"
    timestamp = datetime.utcnow()
    data_to_hash = f"{actor_email}{action}{timestamp}{previous_hash}"
    secret_key = app.config['SECRET_KEY'].encode('utf-8')
    current_hash = hmac.new(secret_key, data_to_hash.encode('utf-8'), hashlib.sha256).hexdigest()
    new_log = AuditLog(actor_email=actor_email, action=action, timestamp=timestamp, previous_hash=previous_hash, current_hash=current_hash)
    db.session.add(new_log)
    db.session.commit()

def verify_audit_chain():
    logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
    previous_hash = "GENESIS"
    secret_key = app.config['SECRET_KEY'].encode('utf-8')
    for log in logs:
        data_to_hash = f"{log.actor_email}{log.action}{log.timestamp}{previous_hash}"
        expected_hash = hmac.new(secret_key, data_to_hash.encode('utf-8'), hashlib.sha256).hexdigest()
        if log.current_hash != expected_hash or log.previous_hash != previous_hash:
            return False, f"Tampering detected at Log ID {log.id}"
        previous_hash = log.current_hash
    return True, "Audit Chain is 100% Secure and Untampered."   

def get_work_hours():
    now = datetime.utcnow()
    if (now.month >= 6 and now.month <= 9) or (now.month == 12 and now.day >= 15) or (now.month == 1 and now.day <= 15):
        return "40 hours/week (Holiday Period)"
    return "20 hours/week (Term Time)"

def is_allowed_file_magic(file):
    if not file or file.filename == '': return False
    filename = secure_filename(file.filename)
    if '.' not in filename: return False
    ext = filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS: return False
    header = file.read(4)
    file.seek(0) 
    if ext == 'pdf' and header == b'%PDF': return True
    if ext in ['jpg', 'jpeg'] and header[:2] == b'\xff\xd8': return True
    if ext == 'png' and header[:4] == b'\x89PNG': return True
    return False

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# Error pages
@app.errorhandler(404)
def not_found_error(error):
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>404</h1><h2>Page Not Found</h2><a href="/">Return to Home</a></div>'), 404

@app.errorhandler(403)
def forbidden_error(error):
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>403</h1><h2>Access Denied</h2><p>You do not have permission to access this page.</p><a href="/">Return to Home</a></div>'), 403

@app.errorhandler(400)
def bad_request_error(error):
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>400</h1><h2>Bad Request</h2><p>The CSRF token is invalid or missing.</p><a href="/">Return to Home</a></div>'), 400

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>500</h1><h2>Internal Server Error</h2><a href="/">Return to Home</a></div>'), 500

@app.errorhandler(429)
def ratelimit_handler(e):
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h2 style="color:red;">Too Many Requests</h2><p>Rate limit exceeded. Try again later.</p><a href="/login">Back to Login</a></div>'), 429

# Routes
@app.route("/")
def home():
    if current_user.is_authenticated:
        if current_user.role == 'student': return redirect(url_for('student_dashboard'))
        elif current_user.role == 'verifier': return redirect(url_for('verifier_dashboard'))
        elif current_user.role == 'employer': return redirect(url_for('employer_dashboard'))
        elif current_user.role == 'admin': return redirect(url_for('admin_dashboard'))
    return "<h1>Welcome to EligibleStampIE</h1><a href='/register'>Register</a> | <a href='/login'>Login</a>"

@app.route("/student", methods=['GET', 'POST'])
@login_required
def student_dashboard():
    if current_user.role != 'student': return "Access Denied.", 403
    
    if request.method == 'POST':
        file = request.files.get('irp_file')
        if is_allowed_file_magic(file):
            # NEW: Hash the file before saving for proof
            file_bytes = file.read()
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            file.seek(0)
            
            filename = secure_filename(file.filename)
            unique_filename = f"user_{current_user.id}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
            file.save(filepath)
            
            current_user.irp_filename = unique_filename
            current_user.irp_hash = file_hash # Save the hash
            current_user.is_verified = False 
            db.session.commit()
            
            add_audit_log(current_user.email, f"Uploaded IRP Document. SHA-256: {file_hash[:10]}...")
            return f"File uploaded securely! <a href='/student'>Go back</a>"
        else:
            return "Invalid file type. Only real PDFs and Images allowed."

    status = "✅ Verified by College" if current_user.is_verified else ("⏳ Pending Verification" if current_user.irp_filename else "❌ No document uploaded")
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    
    share_link_html = ""
    if current_user.is_verified:
        if current_user.share_token and current_user.token_expiry and current_user.token_expiry > datetime.utcnow():
            share_link_html = f'''
            <div style="border:1px solid green; padding:10px; margin-top:20px; background:#e8f5e9;">
                <h3>Share with Employer</h3>
                <p><b>Bound to:</b> {current_user.link_employer_email}</p>
                <p>Send this secure link to them:</p>
                <code>http://127.0.0.1:5000/verify/{current_user.share_token}</code>
                <p><small>Expires on: {current_user.token_expiry.strftime("%Y-%m-%d %H:%M")}</small></p>
            </div>
            '''
        else:
            share_link_html = '''
            <div style="border:1px solid blue; padding:10px; margin-top:20px; background:#e3f2fd;">
                <h3>Generate Share Link</h3>
                <p>Who are you sharing this with? Enter the employer's email:</p>
                <form method="POST" action="/generate_link">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="email" name="employer_email" required placeholder="boss@company.com">
                    <button type="submit">Generate Link</button>
                </form>
            </div>
            '''

    return render_template_string('''
        <h2>Student Dashboard</h2>
        <p>Welcome, {{ current_user.email }}</p>
        {{ mfa_status|safe }}
        <p><b>Status:</b> {{ status }}</p>
        {% if current_user.irp_hash %}<p><b>Document Hash Proof:</b> <code>{{ current_user.irp_hash[:20] }}...</code></p>{% endif %}
        <hr>
        <h3>Upload IRP Document</h3>
        <form method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="file" name="irp_file" required>
            <button type="submit">Upload</button>
        </form><br>
        {{ share_link_html|safe }}
        <br><hr>
        <a href="/revoke_link" style="color:red;">Revoke Share Link</a> | 
        <a href="/delete_account" style="color:red;" onclick="return confirm('Are you sure?');">Delete My Account</a>
        <br><br><a href="/logout">Logout</a>
    ''', status=status, share_link_html=share_link_html, mfa_status=mfa_status)

@app.route("/generate_link", methods=['POST'])
@login_required
@csrf.exempt
def generate_link():
    if current_user.role != 'student': return "Access Denied", 403
    employer_email = request.form.get('employer_email')
    employer = User.query.filter_by(email=employer_email, role='employer').first()
    if not employer: return "Error: No employer account exists with that email. <a href='/student'>Go back</a>"
    
    current_user.share_token = secrets.token_urlsafe(32)
    current_user.token_expiry = datetime.utcnow() + timedelta(days=31)
    current_user.link_employer_email = employer_email 
    db.session.commit()
    add_audit_log(current_user.email, f"Generated link for employer: {employer_email}")
    return redirect(url_for('student_dashboard'))

@app.route("/revoke_link")
@login_required
def revoke_link():
    if current_user.role != 'student': return "Access Denied", 403
    current_user.share_token = None
    current_user.token_expiry = None
    current_user.link_employer_email = None
    db.session.commit()
    add_audit_log(current_user.email, "Revoked link")
    return redirect(url_for('student_dashboard'))

@app.route("/delete_account")
@login_required
def delete_account():
    user_email = current_user.email
    logs = AuditLog.query.filter_by(actor_email=user_email).all()
    for log in logs: log.actor_email = "DELETED_USER"
    db.session.delete(current_user)
    db.session.commit()
    logout_user()
    return f"Account deleted. <a href='/register'>Register again</a>"

@app.route("/verifier", methods=['GET', 'POST'])
@login_required
def verifier_dashboard():
    if current_user.role != 'verifier': return "Access Denied.", 403
    
    if request.method == 'POST':
        student = db.session.get(User, int(request.form.get('student_id')))
        action = request.form.get('action') # NEW: Check if approve or reject
        
        if student and student.irp_filename:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], student.irp_filename)
            if os.path.exists(filepath): os.remove(filepath) # Delete file in both cases
            
            if action == 'approve':
                student.is_verified = True
                add_audit_log(current_user.email, f"Verified student: {student.email}")
                msg = "approved. File deleted."
            else:
                student.is_verified = False
                add_audit_log(current_user.email, f"Rejected student: {student.email}")
                msg = "rejected. File deleted."
                
            student.irp_filename = None 
            db.session.commit()
            return f"Student {student.email} {msg} <a href='/verifier'>Go back</a>"
            
    pending = User.query.filter_by(role='student', is_verified=False).all()
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    html = "<h2>Verifier Dashboard</h2>" + mfa_status
    for s in pending:
        if s.irp_filename:
            html += f'''
            <div style="border:1px solid black; padding:10px; margin:10px;">
                <p>Student: <b>{s.email}</b></p>
                <form method="POST" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="{{{{ csrf_token() }}}}">
                    <input type="hidden" name="student_id" value="{s.id}">
                    <input type="hidden" name="action" value="approve">
                    <button type="submit" style="background:green; color:white;">Approve & Delete</button>
                </form>
                <form method="POST" style="display:inline; margin-left:10px;">
                    <input type="hidden" name="csrf_token" value="{{{{ csrf_token() }}}}">
                    <input type="hidden" name="student_id" value="{s.id}">
                    <input type="hidden" name="action" value="reject">
                    <button type="submit" style="background:red; color:white;">Reject & Delete</button>
                </form>
            </div>
            '''
    html += "<br><a href='/logout'>Logout</a>"
    return render_template_string(html)

@app.route("/employer")
@login_required
def employer_dashboard():
    if current_user.role != 'employer': return "Access Denied.", 403
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA</a></p>"
    
    # Calculate combined hours
    total_hours = db.session.query(db.func.sum(WorkHours.hours)).filter_by(student_email="student@test.com").scalar() or 0
    limit = 40 if "40 hours" in get_work_hours() else 20
    remaining = limit - total_hours
    warning = f"<p style='color:red; font-weight:bold;'>⚠️ Student has only {remaining} hours remaining this week!</p>" if remaining < 5 else ""

    return render_template_string('''
        <h2>Employer Dashboard</h2>
        <p>Welcome, {{ current_user.email }}.</p>
        {{ mfa_status|safe }}
        <hr>
        <h3>View Student Link</h3>
        <form method="GET" action="/verify/redirect">
            <input type="text" name="link" placeholder="http://127.0.0.1:5000/verify/..." style="width: 300px;" required>
            <button type="submit">View Eligibility</button>
        </form>
        
        <hr>
        <h3>Log Student Hours</h3>
        <p>Total logged hours this week: {{ total_hours }} / {{ limit }}</p>
        {{ warning|safe }}
        <form method="POST" action="/log_hours">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="number" name="hours" min="1" max="20" required>
            <button type="submit">Log Hours</button>
        </form>
        <br><a href="/logout">Logout</a>
    ''', mfa_status=mfa_status, total_hours=total_hours, limit=limit, warning=warning)

# NEW: Log hours route
@app.route("/log_hours", methods=['POST'])
@login_required
def log_hours():
    if current_user.role != 'employer': return "Access Denied", 403
    hours = int(request.form.get('hours'))
    new_log = WorkHours(student_email="student@test.com", employer_email=current_user.email, hours=hours)
    db.session.add(new_log)
    db.session.commit()
    add_audit_log(current_user.email, f"Logged {hours} hours for student")
    return redirect(url_for('employer_dashboard'))

@app.route("/verify/redirect")
@login_required
def redirect_to_token():
    full_link = request.args.get('link', '')
    token = full_link.split('/')[-1]
    return redirect(url_for('verify_student', token=token))

@app.route("/setup_mfa")
@login_required
def setup_mfa():
    if not current_user.mfa_secret:
        current_user.mfa_secret = pyotp.random_base32()
        db.session.commit()
    totp_uri = pyotp.totp.TOTP(current_user.mfa_secret).provisioning_uri(name=current_user.email, issuer_name="EligibleStampIE")
    img = qrcode.make(totp_uri)
    buf = io.BytesIO(); img.save(buf)
    image_base64 = base64.b64encode(buf.getvalue()).decode('utf-8')
    return f'<div style="text-align:center; margin-top:50px;"><h2>Setup MFA</h2><p>Scan QR:</p><img src="data:image/png;base64,{image_base64}"><p>Or enter key: <b>{current_user.mfa_secret}</b></p><p><a href="/">Go to Dashboard</a></p></div>'

@app.route("/verify_2fa", methods=['GET', 'POST'])
def verify_2fa():
    user_id = session.get('pre_2fa_user_id')
    if not user_id: return redirect(url_for('login'))
    user = db.session.get(User, user_id)
    if request.method == 'POST':
        if pyotp.TOTP(user.mfa_secret).verify(request.form.get('code')):
            login_user(user)
            session.pop('pre_2fa_user_id', None)
            add_audit_log(user.email, "Logged in via MFA")
            return redirect(url_for('home'))
        else:
            add_audit_log(user.email, "Failed MFA login")
            return "Invalid code. <a href='/verify_2fa'>Try again</a>"
    return render_template_string('<h2>Enter Authenticator Code</h2><form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="text" name="code" required><br><br><button type="submit">Verify</button></form>')

@app.route("/admin")
@login_required
def admin_dashboard():
    if current_user.role != 'admin': return "Access Denied.", 403
    all_users = User.query.all()
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    
    html = "<h2>Admin Dashboard</h2><p>Welcome, System Administrator.</p>" + mfa_status + "<h3>Registered Users</h3>"
    html += "<table border='1' style='border-collapse: collapse; width: 100%; font-size: 14px;'><tr style='background-color:#eee;'><th>ID</th><th>Email</th><th>Role</th><th>Verified Status</th></tr>"
    for u in all_users:
        status = "✅ Verified" if u.is_verified else "❌ Not Verified"
        if u.role != 'student': status = "N/A"
        html += f"<tr><td>{u.id}</td><td>{u.email}</td><td>{u.role.capitalize()}</td><td>{status}</td></tr>"
    
    html += "</table><br><h3>Audit Log</h3><table border='1' style='border-collapse: collapse; width: 100%; font-size: 12px;'><tr style='background-color:#eee;'><th>ID</th><th>Actor</th><th>Action</th><th>Time</th><th>Hash Chain</th></tr>"
    for log in AuditLog.query.order_by(AuditLog.id.desc()).all():
        html += f"<tr><td>{log.id}</td><td>{log.actor_email}</td><td>{log.action}</td><td>{log.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</td><td style='color:green;'>{log.current_hash[:15]}...</td></tr>"
    
    html += "</table><br><a href='/logout'>Logout</a>"
    
    is_valid, message = verify_audit_chain()
    if is_valid:
        html += f"<p style='color:green; font-weight:bold;'>✅ {message}</p>"
    else:
        html += f"<p style='color:red; font-weight:bold;'>❌ {message}</p>"
    return html

@app.route("/verify/<token>")
def verify_student(token):
    student = User.query.filter_by(share_token=token).first()
    if not student or student.token_expiry < datetime.utcnow():
        return "<h2>❌ Invalid or Expired Link</h2>"
    if not current_user.is_authenticated or current_user.email != student.link_employer_email:
        return "<h2>❌ Access Denied</h2><p>This link was shared with a different employer. Please log in with the correct account.</p>"
    add_audit_log(current_user.email, f"Viewed link for student: {student.email}")
    return f'<div style="text-align:center; margin-top:50px; font-family:Arial;"><h1 style="color:green;">✅ Verified Student</h1><h2>{student.email}</h2><p><b>Status:</b> Stamp 2</p><p><b>Work Allowance:</b> {get_work_hours()}</p></div>'

@app.route("/register", methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        role = request.form.get('role')
        user = User.query.filter_by(email=email).first()
        if user: return "Email exists. <a href='/register'>Try again</a>"
        new_user = User(email=email, password_hash=generate_password_hash(password, method='scrypt'), role=role)
        db.session.add(new_user); db.session.commit()
        add_audit_log(email, f"Registered: {role}")
        return "Registration successful! <a href='/login'>Login here</a>"
    return render_template_string('''
        <h2>Register</h2>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Email: <input type="email" name="email" required><br><br>
            Password: <input type="password" name="password" required><br><br>
            Role: <select name="role">
                <option value="student">Student</option>
                <option value="verifier">Verifier (College)</option>
                <option value="employer">Employer</option>
                <option value="admin">Admin</option>
            </select><br><br>
            <button type="submit">Register</button>
        </form>
    ''')

@app.route("/login", methods=['GET', 'POST'])
@limiter.limit("5 per minute") 
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            if user.mfa_secret:
                session['pre_2fa_user_id'] = user.id
                return redirect(url_for('verify_2fa'))
            login_user(user)
            add_audit_log(email, "Logged in")
            return redirect(url_for('home'))
        else:
            add_audit_log(email, "Failed login")
            return "Invalid credentials. <a href='/login'>Try again</a>"
    return render_template_string('''
        <h2>Login</h2>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Email: <input type="email" name="email" required><br><br>
            Password: <input type="password" name="password" required><br><br>
            <button type="submit">Login</button>
        </form>
    ''')

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))

with app.app_context():
    db.create_all()

@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline';"
    return response

if __name__ == "__main__":
    app.run(debug=False)