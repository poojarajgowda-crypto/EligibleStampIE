from app import app, db, User
from werkzeug.security import generate_password_hash

with app.app_context():
    admin_email = "admin@test.com"
    if not User.query.filter_by(email=admin_email).first():
        admin = User(email=admin_email, password_hash=generate_password_hash("123", method='scrypt'), role='admin')
        db.session.add(admin)
        db.session.commit()
        print(f"Admin account created: {admin_email} / 123")
    else:
        print("Admin already exists.")