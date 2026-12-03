import pytest
import io
from werkzeug.datastructures import FileStorage
from app import app, db, User, get_work_hours, is_allowed_file_magic, add_audit_log, verify_audit_chain, AuditLog

@pytest.fixture
def client():
    # Configure the app for testing
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False # Disable CSRF for tests
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:' # Use in-memory DB
    
    with app.app_context():
        db.create_all()
        yield app.test_client() # This gives us a "fake browser"
        db.session.remove()
        db.drop_all()

def test_home_page_loads(client):
    response = client.get('/')
    assert response.status_code == 200
    assert b"Welcome to EligibleStampIE" in response.data

def test_admin_requires_login(client):
    response = client.get('/admin')
    assert response.status_code == 302 # Redirect to login
    assert b"/login" in response.data or response.headers['Location'].endswith('/login')

def test_register_student_requires_irp(client):
    response = client.post('/register_student', data={
        'email': 'test@student.com',
        'password': '123',
        'irp_number': '' # Empty IRP
    })
    assert b"IRP Number is required" in response.data

def test_duplicate_irp_rejected(client):
    # Register first student
    client.post('/register_student', data={'email': 'a@test.com', 'password': '123', 'irp_number': '12345'})
    # Try to register second with same IRP
    response = client.post('/register_student', data={'email': 'b@test.com', 'password': '123', 'irp_number': '12345'})
    assert b"already registered" in response.data

def test_password_is_hashed(client):
    client.post('/register_student', data={'email': 'hash@test.com', 'password': 'plainpassword', 'irp_number': '99999'})
    user = User.query.filter_by(email='hash@test.com').first()
    assert user.password_hash != 'plainpassword'
    assert user.password_hash.startswith('scrypt:')

def test_login_wrong_password(client):
    client.post('/register_student', data={'email': 'login@test.com', 'password': '123', 'irp_number': '88888'})
    response = client.post('/login', data={'email': 'login@test.com', 'password': 'wrongpassword'})
    assert b"Invalid credentials" in response.data

def test_login_redirects_to_mfa(client):
    client.post('/register_student', data={'email': 'mfa@test.com', 'password': '123', 'irp_number': '77777'})
    response = client.post('/login', data={'email': 'mfa@test.com', 'password': '123'})
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/setup_mfa')

def test_work_hours_rule():
    hours = get_work_hours()
    assert "20 hours" in hours or "40 hours" in hours

def test_fake_file_rejected():
    # Create a fake file in memory (not a real image)
    fake_file = FileStorage(stream=io.BytesIO(b"fake data"), filename="test.jpg")
    assert is_allowed_file_magic(fake_file) == False

def test_admin_delete_protected(client):
    # Create an admin and a student
    client.post('/register_student', data={'email': 'del@test.com', 'password': '123', 'irp_number': '999'})
    
    with app.app_context():
        # Manually create an admin
        from app import generate_password_hash
        admin = User(email='admin@test.com', password_hash=generate_password_hash('123', method='scrypt'), role='admin')
        db.session.add(admin)
        db.session.commit()
        student = User.query.filter_by(email='del@test.com').first()
        student_id = student.id
        
    # Try to delete the student WITHOUT logging in as admin
    response = client.post(f'/admin/delete_user/{student_id}')
    assert response.status_code == 302 # Redirected to login
    
    # Student should still exist
    with app.app_context():
        assert User.query.filter_by(email='del@test.com').first() is not None

def test_audit_chain_detects_tampering(client):
    from app import app, db
    with app.app_context():
        # Add two normal logs
        add_audit_log("admin@test.com", "First Action")
        add_audit_log("admin@test.com", "Second Action")
        
        # Check it's valid
        valid, msg = verify_audit_chain()
        assert valid == True
        
        # HACKER ATTACK: Tamper with the first log directly in the DB
        log = AuditLog.query.first()
        log.action = "Hacked Action"
        db.session.commit()
        
        # Check it detects the tampering
        valid, msg = verify_audit_chain()
        assert valid == False
        assert "Tampering detected" in msg        