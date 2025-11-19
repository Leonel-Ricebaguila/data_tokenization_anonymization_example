"""
Setup script for GDPR-Compliant Data Protection Platform.

This script helps initialize the database and create default users.
"""
import os
import sys
from app import app, db, init_db
from models.user import User, UserRole


def create_default_users():
    """Create default users for testing."""
    with app.app_context():
        # Create admin user
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                email='admin@school.edu',
                role=UserRole.ADMIN,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            admin.set_password('admin123')
            db.session.add(admin)
            print("[OK] Created admin user (username: admin, password: admin123)")
        
        # Create teacher user
        if not User.query.filter_by(username='teacher').first():
            teacher = User(
                username='teacher',
                email='teacher@school.edu',
                role=UserRole.TEACHER,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            teacher.set_password('teacher123')
            db.session.add(teacher)
            print("[OK] Created teacher user (username: teacher, password: teacher123)")
        
        # Create student user
        if not User.query.filter_by(username='student').first():
            student = User(
                username='student',
                email='student@school.edu',
                role=UserRole.STUDENT,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            student.set_password('student123')
            db.session.add(student)
            print("[OK] Created student user (username: student, password: student123)")
        
        # Create auditor user
        if not User.query.filter_by(username='auditor').first():
            auditor = User(
                username='auditor',
                email='auditor@school.edu',
                role=UserRole.AUDITOR,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            auditor.set_password('auditor123')
            db.session.add(auditor)
            print("[OK] Created auditor user (username: auditor, password: auditor123)")
        
        db.session.commit()
        print("\n[WARNING] Default passwords are for development only!")
        print("   Change all passwords before deploying to production!\n")


if __name__ == '__main__':
    print("Setting up GDPR-Compliant Data Protection Platform...\n")
    
    # Initialize database
    print("Initializing database...")
    init_db()
    print("[OK] Database initialized\n")
    
    # Create default users
    print("Creating default users...")
    create_default_users()
    
    print("[OK] Setup complete!")
    print("\nYou can now run the application with: python app.py")

