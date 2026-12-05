import os
import secrets
import pyotp
import qrcode
import io
import base64
import hashlib
import hmac
from datetime import datetime, timedelta
from flask import Flask, render_template_string, request, redirect, url_for, session, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') 
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///eligiblestamp.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30) 

UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024 
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf'}

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(150), nullable=False)
    role = db.Column(db.String(50), nullable=False, default='student')
    irp_number = db.Column(db.String(50), unique=True, nullable=True) 
    irp_filename = db.Column(db.String(200), nullable=True) 
    irp_hash = db.Column(db.String(64), nullable=True) 
    is_verified = db.Column(db.Boolean, default=False) 
    rejection_reason = db.Column(db.String(255), nullable=True) # NEW: For Reject feature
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

@app.errorhandler(404)
def not_found_error(error): return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>404</h1><h2>Page Not Found</h2><a href="/">Return to Home</a></div>'), 404
@app.errorhandler(403)
def forbidden_error(error): return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>403</h1><h2>Access Denied</h2><p>You do not have permission to access this page.</p><a href="/">Return to Home</a></div>'), 403
@app.errorhandler(400)
def bad_request_error(error): return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>400</h1><h2>Bad Request</h2><p>The request was invalid or the CSRF token was missing.</p><a href="/">Return to Home</a></div>'), 400
@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template_string('<div style="text-align:center; margin-top:50px;"><h1>500</h1><h2>Internal Server Error</h2><a href="/">Return to Home</a></div>'), 500
@app.errorhandler(429)
def ratelimit_handler(e): return render_template_string('<div style="text-align:center; margin-top:50px;"><h2 style="color:red;">Too Many Requests</h2><p>Rate limit exceeded. You have attempted to log in too many times.</p><p><b>Please wait 1 minute before trying again.</b></p><a href="/login">Back to Login</a></div>'), 429

@app.route("/")
def home():
    if current_user.is_authenticated:
        if current_user.role == 'student': return redirect(url_for('student_dashboard'))
        elif current_user.role == 'verifier': return redirect(url_for('verifier_dashboard'))
        elif current_user.role == 'employer': return redirect(url_for('employer_dashboard'))
        elif current_user.role == 'admin': return redirect(url_for('admin_dashboard'))
    return '''
    <h1>Welcome to EligibleStampIE</h1>
    <h3>Student Registration</h3>
    <a href='/register_student'>Register as a Student</a><br><br>
    <h3>Employer Registration</h3>
    <a href='/register_employer'>Register as an Employer</a><br><br>
    <h3>Already have an account?</h3>
    <a href='/login'>Login here</a>
    '''

@app.route("/register_student", methods=['GET', 'POST'])
def register_student():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        irp_number = request.form.get('irp_number')
        
        if not irp_number:
            return "Error: IRP Number is required. <a href='/register_student'>Try again</a>"
            
        user = User.query.filter_by(email=email).first()
        if user: return "Email exists. <a href='/register_student'>Try again</a>"
        
        irp_exists = User.query.filter_by(irp_number=irp_number).first()
        if irp_exists: return "Error: This IRP number is already registered. <a href='/register_student'>Try again</a>"
            
        new_user = User(email=email, password_hash=generate_password_hash(password, method='scrypt'), role='student', irp_number=irp_number)
        db.session.add(new_user); db.session.commit()
        add_audit_log(email, "Registered: student")
        return "Student registration successful! <a href='/login'>Login here</a>"
    return render_template_string('''
        <h2>Student Registration</h2>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Email: <input type="email" name="email" required><br><br>
            Password: <input type="password" name="password" required><br><br>
            IRP Number: <input type="text" name="irp_number" required placeholder="e.g. 123456789"><br><br>
            <button type="submit">Register as Student</button>
        </form><br><a href="/">Back to Home</a>
    ''')

@app.route("/register_employer", methods=['GET', 'POST'])
def register_employer():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        user = User.query.filter_by(email=email).first()
        if user: return "Email exists. <a href='/register_employer'>Try again</a>"
            
        new_user = User(email=email, password_hash=generate_password_hash(password, method='scrypt'), role='employer')
        db.session.add(new_user); db.session.commit()
        add_audit_log(email, "Registered: employer")
        return "Employer registration successful! <a href='/login'>Login here</a>"
    return render_template_string('''
        <h2>Employer Registration</h2>
        <p style="color:gray;">Note: Only employers can self-register. Staff accounts are managed internally.</p>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Email: <input type="email" name="email" required><br><br>
            Password: <input type="password" name="password" required><br><br>
            <button type="submit">Register as Employer</button>
        </form><br><a href="/">Back to Home</a>
    ''')

@app.route("/student", methods=['GET', 'POST'])
@login_required
def student_dashboard():
    if current_user.role != 'student': return "Access Denied.", 403
    
    if request.method == 'POST':
        file = request.files.get('irp_file')
        if is_allowed_file_magic(file):
            if current_user.irp_filename:
                old_path = os.path.join(app.config['UPLOAD_FOLDER'], current_user.irp_filename)
                if os.path.exists(old_path): os.remove(old_path)
                
            file_bytes = file.read()
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            file.seek(0)
            
            ext = secure_filename(file.filename).rsplit('.', 1)[1].lower()
            unique_filename = f"user_{current_user.id}_{secrets.token_hex(8)}.{ext}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
            file.save(filepath)
            
            current_user.irp_filename = unique_filename
            current_user.irp_hash = file_hash
            current_user.is_verified = False 
            current_user.rejection_reason = None
            db.session.commit()
            
            add_audit_log(current_user.email, f"Uploaded IRP. SHA-256: {file_hash[:10]}...")
            return f"File uploaded securely! <a href='/student'>Go back</a>"
        else:
            return "Invalid file type. Only real PDFs and Images allowed."

    if current_user.is_verified:
        status = "✅ Verified by College"
    elif current_user.rejection_reason:
        status = f"❌ Rejected by College: {current_user.rejection_reason}"
    elif current_user.irp_filename:
        status = "⏳ Pending Verification"
    else:
        status = "❌ No document uploaded"
        
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    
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

        {% if current_user.is_verified %}
            {% if current_user.share_token and current_user.token_expiry > now %}
                <div style="border:1px solid green; padding:10px; margin-top:20px; background:#e8f5e9;">
                    <h3>Share with Employer</h3>
                    <p><b>Bound to:</b> {{ current_user.link_employer_email }}</p>
                    <p>Send this secure link to them:</p>
                    <code>http://127.0.0.1:5000/verify/{{ current_user.share_token }}</code>
                    <p><small>Expires on: {{ current_user.token_expiry.strftime("%Y-%m-%d %H:%M") }}</small></p>
                </div>
            {% else %}
                <div style="border:1px solid blue; padding:10px; margin-top:20px; background:#e3f2fd;">
                    <h3>Generate Share Link</h3>
                    <p>Who are you sharing this with? Enter the employer's email:</p>
                    <form method="POST" action="/generate_link">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <input type="email" name="employer_email" required placeholder="boss@company.com">
                        <label>Link Duration:</label>
                        <select name="duration">
                            <option value="7">7 Days</option>
                            <option value="30">30 Days</option>
                            <option value="180">6 Months</option>
                        </select>
                        <button type="submit">Generate Link</button>
                    </form>
                </div>
            {% endif %}
        {% endif %}

        <br><hr>
        <form method="POST" action="/revoke_link" style="display:inline;">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit" style="color:red; background:none; border:none; cursor:pointer; text-decoration:underline;">Revoke Share Link</button>
        </form>
        | 
        <form method="POST" action="/delete_account" style="display:inline;">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit" style="color:red; background:none; border:none; cursor:pointer; text-decoration:underline;" onclick="return confirm('Are you sure?');">Delete My Account</button>
        </form>
        <br><br><a href="/logout">Logout</a>
    ''', status=status, mfa_status=mfa_status, now=datetime.utcnow())

@app.route("/generate_link", methods=['POST'])
@login_required
def generate_link():
    if current_user.role != 'student': return "Access Denied", 403
    employer_email = request.form.get('employer_email')
    duration = request.form.get('duration')
    
    if duration not in ['7', '30', '180']:
        return "Invalid duration. <a href='/student'>Go back</a>"
        
    employer = User.query.filter_by(email=employer_email, role='employer').first()
    if not employer: return "Error: No employer account exists with that email. <a href='/student'>Go back</a>"
    
    current_user.share_token = secrets.token_urlsafe(32)
    current_user.token_expiry = datetime.utcnow() + timedelta(days=int(duration))
    current_user.link_employer_email = employer_email 
    db.session.commit()
    add_audit_log(current_user.email, f"Generated link for employer: {employer_email} ({duration} days)")
    return redirect(url_for('student_dashboard'))

@app.route("/revoke_link", methods=['POST'])
@login_required
def revoke_link():
    if current_user.role != 'student': return "Access Denied", 403
    current_user.share_token = None
    current_user.token_expiry = None
    current_user.link_employer_email = None
    db.session.commit()
    add_audit_log(current_user.email, "Revoked link")
    return redirect(url_for('student_dashboard'))

@app.route("/delete_account", methods=['POST'])
@login_required
def delete_account():
    user_email = current_user.email
    role = current_user.role
    
    add_audit_log(user_email, f"Account deleted by user ({role})")
    
    if current_user.irp_filename:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], current_user.irp_filename)
        if os.path.exists(filepath): os.remove(filepath)
        
    db.session.delete(current_user)
    db.session.commit()
    logout_user()
    
    if role == 'student':
        return f"Student account deleted. <a href='/register_student'>Register again</a>"
    else:
        return f"Employer account deleted. <a href='/register_employer'>Register again</a>"

@app.route("/view_document/<int:student_id>")
@login_required
def view_document(student_id):
    if current_user.role != 'verifier': return "Access Denied.", 403
    
    student = db.session.get(User, student_id)
    
    if not student or student.role != 'student' or not student.irp_filename: 
        return "No document found."
    
    add_audit_log(current_user.email, f"Viewed document for student ID: {student.id}")
    return send_from_directory(app.config['UPLOAD_FOLDER'], student.irp_filename)

@app.route("/verifier", methods=['GET', 'POST'])
@login_required
def verifier_dashboard():
    if current_user.role != 'verifier': return "Access Denied.", 403
    
    if request.method == 'POST':
        student_id = request.form.get('student_id')
        if not student_id: return "Invalid request.", 400
        
        student = db.session.get(User, int(student_id))
        action = request.form.get('action')
        
        if student and student.role == 'student' and student.irp_filename:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], student.irp_filename)
            if os.path.exists(filepath): os.remove(filepath)
            
            if action == 'approve':
                student.is_verified = True
                student.rejection_reason = None 
                add_audit_log(current_user.email, f"Verified student ID: {student.id}")
                msg = "approved. File deleted."
            else:
                student.is_verified = False
                student.rejection_reason = "Document was unreadable or did not match your IRP number."
                add_audit_log(current_user.email, f"Rejected student ID: {student.id}")
                msg = "rejected. File deleted."
                
            student.irp_filename = None 
            db.session.commit()
            return f"Student ID {student.id} {msg} <a href='/verifier'>Go back</a>"
            
    pending = User.query.filter_by(role='student', is_verified=False).all()
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    
    return render_template_string('''
        <h2>Verifier Dashboard</h2>
        {{ mfa_status|safe }}
        {% for s in pending %}
            {% if s.irp_filename %}
            <div style="border:1px solid black; padding:10px; margin:10px;">
                <p>Student Email: <b>{{ s.email }}</b></p>
                <p>IRP Number: <b>{{ s.irp_number }}</b></p>
                <p><a href="/view_document/{{ s.id }}" target="_blank" style="background:blue; color:white; padding:5px; text-decoration:none;">👁️ View Uploaded Document</a></p>
                
                <form method="POST" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="hidden" name="student_id" value="{{ s.id }}">
                    <input type="hidden" name="action" value="approve">
                    <button type="submit" style="background:green; color:white;">Approve & Delete</button>
                </form>
                <form method="POST" style="display:inline; margin-left:10px;">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="hidden" name="student_id" value="{{ s.id }}">
                    <input type="hidden" name="action" value="reject">
                    <button type="submit" style="background:red; color:white;">Reject & Delete</button>
                </form>
            </div>
            {% endif %}
        {% endfor %}
        <br><a href='/logout'>Logout</a>
    ''', mfa_status=mfa_status, pending=pending)

@app.route("/employer")
@login_required
def employer_dashboard():
    if current_user.role != 'employer': return "Access Denied.", 403
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA</a></p>"
    
    active_students = User.query.filter_by(link_employer_email=current_user.email).all()
    limit = 40 if "40 hours" in get_work_hours() else 20
    
    start_of_week = datetime.utcnow() - timedelta(days=datetime.utcnow().weekday())
    start_of_week = start_of_week.replace(hour=0, minute=0, second=0, microsecond=0)
    
    student_hours_data = []
    for student in active_students:
        hours = db.session.query(db.func.sum(WorkHours.hours)).filter(
            WorkHours.student_email == student.email,
            WorkHours.date_logged >= start_of_week
        ).scalar() or 0
        
        remaining = limit - hours
        warning = ""
        if remaining < 0:
            warning = f"<span style='color:red; font-weight:bold;'>⚠️ Exceeds limit by {abs(remaining)} hrs!</span>"
        elif remaining < 5:
            warning = f"<span style='color:red;'>⚠️ Only {remaining} hrs left!</span>"
        else:
            warning = "<span style='color:green;'>✅ Within limit</span>"
            
        student_hours_data.append({
            'email': student.email,
            'hours': hours,
            'warning': warning
        })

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
        <form method="POST" action="/log_hours">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="email" name="student_email" placeholder="Student's Email" required>
            <input type="number" name="hours" min="1" max="40" required>
            <button type="submit">Log Hours</button>
        </form>
        
        <hr>
        <h3>Current Weekly Hours (Limit: {{ limit }} hrs/week)</h3>
        {% if student_hours_data %}
            <table border='1' style='border-collapse: collapse; width: 100%; text-align: left;'>
                <tr style='background-color:#eee;'><th>Student Email</th><th>Hours Logged</th><th>Status</th></tr>
                {% for data in student_hours_data %}
                <tr>
                    <td>{{ data.email }}</td>
                    <td>{{ data.hours }} / {{ limit }}</td>
                    <td>{{ data.warning|safe }}</td>
                </tr>
                {% endfor %}
            </table>
        {% else %}
            <p>No students have shared a link with you yet.</p>
        {% endif %}

        <br><hr>
        <form method="POST" action="/delete_account" style="display:inline;">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit" style="color:red; background:none; border:none; cursor:pointer; text-decoration:underline;" onclick="return confirm('Are you sure? This cannot be undone.');">Delete My Account</button>
        </form>
        <br><br><a href="/logout">Logout</a>
    ''', mfa_status=mfa_status, limit=limit, student_hours_data=student_hours_data)

@app.route("/log_hours", methods=['POST'])
@login_required
def log_hours():
    if current_user.role != 'employer': return "Access Denied", 403
    
    student_email = request.form.get('student_email')
    hours_str = request.form.get('hours')
    
    if not hours_str or not hours_str.isdigit(): return "Invalid hours format.", 400
    hours = int(hours_str)
    if hours < 1 or hours > 40: return "Hours must be between 1 and 40.", 400

    student = User.query.filter_by(email=student_email, link_employer_email=current_user.email).first()
    
    if not student or not student.share_token or student.token_expiry < datetime.utcnow() or not student.is_verified:
        return "Access Denied: You do not have a valid, active share link for this student, or the student is pending re-verification.", 403

    new_log = WorkHours(student_email=student_email, employer_email=current_user.email, hours=hours)
    db.session.add(new_log)
    db.session.commit()
    add_audit_log(current_user.email, f"Logged {hours} hours for student ID: {student.id}")
    return redirect(url_for('employer_dashboard'))

@app.route("/verify/redirect")
@login_required
def redirect_to_token():
    full_link = request.args.get('link', '')
    token = full_link.split('/')[-1]
    return redirect(url_for('verify_student', token=token))

@app.route("/setup_mfa", methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def setup_mfa():
    user_id = session.get('pre_2fa_user_id')
    if not user_id: return redirect(url_for('login'))
    user = db.session.get(User, user_id)
    
    if user.mfa_secret:
        return redirect(url_for('verify_2fa'))

    if 'pending_mfa_secret' not in session:
        session['pending_mfa_secret'] = pyotp.random_base32()
        
    if request.method == 'POST':
        code = request.form.get('code')
        if pyotp.TOTP(session['pending_mfa_secret']).verify(code):
            user.mfa_secret = session['pending_mfa_secret']
            db.session.commit()
            login_user(user)
            session.permanent = True
            session.pop('pre_2fa_user_id', None)
            session.pop('pending_mfa_secret', None)
            add_audit_log(user.email, "MFA Setup Complete and Logged in")
            return redirect(url_for('home'))
        else:
            return "Invalid code. <a href='/setup_mfa'>Try again</a>"
            
    totp_uri = pyotp.totp.TOTP(session['pending_mfa_secret']).provisioning_uri(name=user.email, issuer_name="EligibleStampIE")
    img = qrcode.make(totp_uri)
    buf = io.BytesIO(); img.save(buf)
    image_base64 = base64.b64encode(buf.getvalue()).decode('utf-8')
    
    return render_template_string('''
        <div style="text-align:center; margin-top:50px;">
            <h2>Setup MFA</h2>
            <p>Scan QR:</p>
            <img src="data:image/png;base64,{{ img_data }}">
            <p>Or enter key: <b>{{ secret }}</b></p>
            <form method="POST">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                Enter 6-digit code to verify: <input type="text" name="code" required>
                <button type="submit">Verify & Enable</button>
            </form>
        </div>
    ''', img_data=image_base64, secret=session['pending_mfa_secret'])

@app.route("/verify_2fa", methods=['GET', 'POST'])
@limiter.limit("5 per minute") 
def verify_2fa():
    user_id = session.get('pre_2fa_user_id')
    if not user_id: return redirect(url_for('login'))
    user = db.session.get(User, user_id)
    
    if not user.mfa_secret:
        return redirect(url_for('setup_mfa'))

    if request.method == 'POST':
        if pyotp.TOTP(user.mfa_secret).verify(request.form.get('code')):
            login_user(user)
            session.permanent = True
            session.pop('pre_2fa_user_id', None)
            add_audit_log(user.email, "Logged in via MFA")
            return redirect(url_for('home'))
        else:
            add_audit_log(user.email, "Failed MFA login")
            return "Invalid code. <a href='/verify_2fa'>Try again</a>"
    return render_template_string('<h2>Enter Authenticator Code</h2><form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="text" name="code" required><br><br><button type="submit">Verify</button></form>')

@app.route("/admin/delete_user/<int:user_id>", methods=['POST'])
@login_required
def admin_delete_user(user_id):
    if current_user.role != 'admin': return "Access Denied", 403
    
    user = db.session.get(User, user_id)
    if not user: return "User not found."
    if user.role == 'admin': return "Cannot delete another admin."
    
    if user.irp_filename:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], user.irp_filename)
        if os.path.exists(filepath): os.remove(filepath)
        
    add_audit_log(current_user.email, f"Admin deleted user ID: {user.id} ({user.email})")
    db.session.delete(user)
    db.session.commit()
    return redirect(url_for('admin_dashboard'))

@app.route("/admin", methods=['GET', 'POST'])
@login_required
def admin_dashboard():
    if current_user.role != 'admin': return "Access Denied.", 403
    
    if request.method == 'POST':
        new_email = request.form.get('new_verifier_email')
        new_password = request.form.get('new_verifier_password')
        
        if User.query.filter_by(email=new_email).first():
            return "Error: Email already exists. <a href='/admin'>Go back</a>"
            
        new_verifier = User(email=new_email, password_hash=generate_password_hash(new_password, method='scrypt'), role='verifier')
        db.session.add(new_verifier)
        db.session.commit()
        add_audit_log(current_user.email, f"Admin created Verifier: {new_email}")
        return f"Verifier {new_email} created successfully! <a href='/admin'>Go back</a>"

    all_users = User.query.all()
    mfa_status = "<p style='color:green;'>✅ MFA enabled</p>" if current_user.mfa_secret else "<p style='color:red;'><a href='/setup_mfa'>Setup MFA (Required)</a></p>"
    
    return render_template_string('''
        <h2>Admin Dashboard</h2>
        <p>Welcome, System Administrator.</p>
        {{ mfa_status|safe }}
        <hr>
        <h3>Create Verifier Account</h3>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            Email: <input type="email" name="new_verifier_email" required>
            Password: <input type="password" name="new_verifier_password" required>
            <button type="submit">Create Verifier</button>
        </form>
        <hr>
        <h3>Registered Users</h3>
        <table border='1' style='border-collapse: collapse; width: 100%; font-size: 14px;'>
            <tr style='background-color:#eee;'><th>ID</th><th>Email</th><th>Role</th><th>IRP Number</th><th>Verified Status</th><th>Action</th></tr>
            {% for u in all_users %}
            <tr>
                <td>{{ u.id }}</td>
                <td>{{ u.email }}</td>
                <td>{{ u.role.capitalize() }}</td>
                <td>{% if u.irp_number and u.irp_number|length > 4 %}••••••{{ u.irp_number[-4:] }}{% else %}N/A{% endif %}</td>
                <td>{% if u.role == 'student' %}{% if u.is_verified %}✅ Verified{% else %}❌ Not Verified{% endif %}{% else %}N/A{% endif %}</td>
                <td>{% if u.role != 'admin' %}
                <form method="POST" action="/admin/delete_user/{{ u.id }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <button type="submit" style="background:red; color:white;">Delete</button>
                </form>
                {% endif %}</td>
            </tr>
            {% endfor %}
        </table>
        <br><h3>Audit Log</h3>
        <table border='1' style='border-collapse: collapse; width: 100%; font-size: 12px;'>
            <tr style='background-color:#eee;'><th>ID</th><th>Actor</th><th>Action</th><th>Time</th><th>Hash Chain</th></tr>
            {% for log in audit_logs %}
            <tr>
                <td>{{ log.id }}</td>
                <td>{{ log.actor_email }}</td>
                <td>{{ log.action }}</td>
                <td>{{ log.timestamp.strftime('%Y-%m-%d %H:%M:%S') }}</td>
                <td style='color:green;'>{{ log.current_hash[:15] }}...</td>
            </tr>
            {% endfor %}
        </table>
        <br>
        {% if chain_valid %}
            <p style='color:green; font-weight:bold;'>✅ {{ chain_message }}</p>
        {% else %}
            <p style='color:red; font-weight:bold;'>❌ {{ chain_message }}</p>
        {% endif %}
        <br><a href='/logout'>Logout</a>
    ''', mfa_status=mfa_status, all_users=all_users, audit_logs=AuditLog.query.order_by(AuditLog.id.desc()).all(), chain_valid=verify_audit_chain()[0], chain_message=verify_audit_chain()[1])

@app.route("/verify/<token>")
def verify_student(token):
    student = User.query.filter_by(share_token=token).first()
    if not student or student.token_expiry < datetime.utcnow():
        return "<h2>❌ Invalid or Expired Link</h2>"
    
    if not student.is_verified:
        return "<h2>❌ Student is not currently verified.</h2>"
        
    if not current_user.is_authenticated or current_user.email != student.link_employer_email:
        return "<h2>❌ Access Denied</h2><p>This link was shared with a different employer. Please log in with the correct account.</p>"
        
    add_audit_log(current_user.email, f"Viewed link for student ID: {student.id}")
    return f'<div style="text-align:center; margin-top:50px; font-family:Arial;"><h1 style="color:green;">✅ Verified Student</h1><h2>{student.email}</h2><p><b>Status:</b> Stamp 2</p><p><b>Work Allowance:</b> {get_work_hours()}</p></div>'

@app.route("/login", methods=['GET', 'POST'])
@limiter.limit("5 per minute") 
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            if not user.mfa_secret:
                session['pre_2fa_user_id'] = user.id
                return redirect(url_for('setup_mfa'))
            
            session['pre_2fa_user_id'] = user.id
            return redirect(url_for('verify_2fa'))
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
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

if __name__ == "__main__":
    app.run(debug=False)