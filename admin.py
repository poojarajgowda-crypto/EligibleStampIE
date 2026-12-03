import os
from dotenv import load_dotenv
from app import app, db, User
from werkzeug.security import generate_password_hash

load_dotenv()

with app.app_context():
    admin_email = os.environ.get('ADMIN_EMAIL')
    if not User.query.filter_by(email=admin_email).first():
        admin = User(email=admin_email, password_hash=generate_password_hash(os.environ.get('ADMIN_PASSWORD'), method='scrypt'), role='admin')
        db.session.add(admin)
        db.session.commit()
        print(f"Admin account created: {admin_email}")
    else:
        print("Admin already exists.")