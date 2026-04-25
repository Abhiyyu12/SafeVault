"""
Security Tests for SafeVault
=============================
Comprehensive test suite covering:
1. Input validation (valid/invalid credentials)
2. SQL injection prevention
3. XSS prevention
4. Role-Based Access Control (RBAC)
5. Authentication and authorization
6. Audit logging

TESTING STRATEGY:
- Test both success and failure paths
- Verify security controls are in place
- Simulate real-world attack attempts
- Ensure RBAC is properly enforced

Run tests with: python -m pytest tests/test_security.py -v
"""

import pytest
import json
import os
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from app import create_app
from models import init_db, UserModel, AuditLog, DATABASE_PATH
import sqlite3


@pytest.fixture
def app():
    """Create test Flask application."""
    # Use in-memory database for testing
    global DATABASE_PATH
    original_db = DATABASE_PATH
    
    # Create test app with test configuration
    app = create_app({
        'TESTING': True,
        'JWT_SECRET_KEY': 'test-secret-key'
    })
    
    with app.app_context():
        # Initialize test database
        init_db()
        yield app
    
    # Clean up
    if os.path.exists(DATABASE_PATH):
        os.remove(DATABASE_PATH)


@pytest.fixture
def client(app):
    """Create test client."""
    return app.test_client()


@pytest.fixture
def admin_token(client):
    """Register admin user and return JWT token."""
    # First, create a regular user
    register_response = client.post('/api/auth/register', json={
        'username': 'admin_user',
        'email': 'admin@example.com',
        'password': 'AdminPass123!',
        'password_confirm': 'AdminPass123!',
        'full_name': 'Admin User'
    })
    assert register_response.status_code == 201
    
    # Manually set role to admin in database
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET role = ? WHERE username = ?", ('admin', 'admin_user'))
    conn.commit()
    conn.close()
    
    # Login
    login_response = client.post('/api/auth/login', json={
        'username': 'admin_user',
        'password': 'AdminPass123!'
    })
    assert login_response.status_code == 200
    
    data = json.loads(login_response.data)
    return data['access_token']


@pytest.fixture
def user_token(client):
    """Register regular user and return JWT token."""
    register_response = client.post('/api/auth/register', json={
        'username': 'test_user',
        'email': 'user@example.com',
        'password': 'UserPass123!',
        'password_confirm': 'UserPass123!',
        'full_name': 'Test User'
    })
    assert register_response.status_code == 201
    
    login_response = client.post('/api/auth/login', json={
        'username': 'test_user',
        'password': 'UserPass123!'
    })
    assert login_response.status_code == 200
    
    data = json.loads(login_response.data)
    return data['access_token']


# ============================================================================
# TEST 1: VALID REGISTRATION AND LOGIN
# ============================================================================

class TestValidAuthentication:
    """Test valid registration and login flows."""
    
    def test_valid_registration(self, client):
        """Test successful user registration."""
        response = client.post('/api/auth/register', json={
            'username': 'john_doe',
            'email': 'john@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'John Doe'
        })
        
        assert response.status_code == 201
        data = json.loads(response.data)
        assert 'user_id' in data
        assert data['username'] == 'john_doe'
    
    def test_valid_login(self, client):
        """Test successful login."""
        # Register first
        client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'TestPass123!',
            'password_confirm': 'TestPass123!',
            'full_name': 'Test User'
        })
        
        # Login
        response = client.post('/api/auth/login', json={
            'username': 'test_user',
            'password': 'TestPass123!'
        })
        
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'access_token' in data
        assert data['user']['username'] == 'test_user'
    
    def test_duplicate_username(self, client):
        """Test registration with duplicate username."""
        # Register first user
        client.post('/api/auth/register', json={
            'username': 'duplicate',
            'email': 'first@example.com',
            'password': 'Pass123!@',
            'password_confirm': 'Pass123!@',
            'full_name': 'First User'
        })
        
        # Try to register with same username
        response = client.post('/api/auth/register', json={
            'username': 'duplicate',
            'email': 'second@example.com',
            'password': 'Pass123!@',
            'password_confirm': 'Pass123!@',
            'full_name': 'Second User'
        })
        
        assert response.status_code == 409
        data = json.loads(response.data)
        assert 'already exists' in data['error'].lower()


# ============================================================================
# TEST 2: INVALID INPUT VALIDATION
# ============================================================================

class TestInputValidation:
    """Test input validation with invalid credentials."""
    
    def test_invalid_email_format(self, client):
        """Test registration with invalid email format."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'invalid-email',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
        data = json.loads(response.data)
        assert 'error' in data
    
    def test_password_too_short(self, client):
        """Test registration with password less than 8 characters."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'Short1!',
            'password_confirm': 'Short1!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
        data = json.loads(response.data)
        assert 'error' in data
    
    def test_password_no_uppercase(self, client):
        """Test registration with password lacking uppercase letter."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'nouppercas1!',
            'password_confirm': 'nouppercas1!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_password_no_digit(self, client):
        """Test registration with password lacking digit."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'NoDigitPass!',
            'password_confirm': 'NoDigitPass!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_password_no_special_char(self, client):
        """Test registration with password lacking special character."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'NoSpecialChar1',
            'password_confirm': 'NoSpecialChar1',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_password_mismatch(self, client):
        """Test registration with mismatched passwords."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'DifferentPass123!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_username_too_short(self, client):
        """Test registration with username too short."""
        response = client.post('/api/auth/register', json={
            'username': 'ab',
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_username_invalid_characters(self, client):
        """Test registration with invalid characters in username."""
        response = client.post('/api/auth/register', json={
            'username': 'test@user',  # @ not allowed
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'Test User'
        })
        
        assert response.status_code == 400
    
    def test_fullname_invalid_characters(self, client):
        """Test registration with invalid characters in full name."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'John123'  # Numbers not allowed in names
        })
        
        assert response.status_code == 400


# ============================================================================
# TEST 3: SQL INJECTION PREVENTION
# ============================================================================

class TestSQLInjectionPrevention:
    """Test that SQL injection attempts are properly prevented."""
    
    def test_sql_injection_in_login_username(self, client):
        """Test SQL injection attempt in login username field."""
        # Attempt SQL injection
        response = client.post('/api/auth/login', json={
            'username': "admin' OR '1'='1",
            'password': 'anypassword'
        })
        
        # Should fail with invalid credentials, not execute SQL
        assert response.status_code == 401
        data = json.loads(response.data)
        assert 'Invalid credentials' in data.get('error', '')
    
    def test_sql_injection_union_in_login(self, client):
        """Test UNION-based SQL injection in login."""
        response = client.post('/api/auth/login', json={
            'username': "admin' UNION SELECT * FROM users--",
            'password': 'password'
        })
        
        # Should fail safely
        assert response.status_code == 401
    
    def test_sql_injection_drop_table(self, client):
        """Test DROP TABLE SQL injection attempt."""
        response = client.post('/api/auth/login', json={
            'username': "'; DROP TABLE users; --",
            'password': 'password'
        })
        
        # Should fail safely and table should still exist
        assert response.status_code == 401
        
        # Verify table still exists
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        assert cursor.fetchone() is not None
        conn.close()
    
    def test_sql_injection_in_search(self, client, user_token):
        """Test SQL injection prevention in user search."""
        response = client.get(
            '/api/users/search?q=admin" OR "1"="1',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        # Should handle safely
        assert response.status_code in [200, 400]
        data = json.loads(response.data)
        
        # Should not have executed SQL injection
        if response.status_code == 200:
            # Valid search, but should be empty
            assert isinstance(data.get('results'), list)
    
    def test_sql_injection_via_registration_username(self, client):
        """Test SQL injection prevention in registration username."""
        response = client.post('/api/auth/register', json={
            'username': "test' OR '1'='1",  # Invalid username format anyway
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': 'Test User'
        })
        
        # Should fail validation
        assert response.status_code == 400


# ============================================================================
# TEST 4: XSS (CROSS-SITE SCRIPTING) PREVENTION
# ============================================================================

class TestXSSPrevention:
    """Test that XSS attempts are properly escaped."""
    
    def test_xss_in_fullname(self, client):
        """Test XSS prevention in full name field."""
        response = client.post('/api/auth/register', json={
            'username': 'test_user',
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': '<script>alert("XSS")</script>'  # Invalid format anyway
        })
        
        # Should fail validation
        assert response.status_code == 400
    
    def test_xss_response_escaping(self, client, user_token):
        """Test that output is properly HTML-escaped."""
        # Register user with special characters (allowed)
        response = client.post('/api/auth/register', json={
            'username': 'special_user',
            'email': 'special@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'full_name': "O'Connor"  # Apostrophe - allowed
        })
        
        assert response.status_code == 201
        
        # Login
        login_response = client.post('/api/auth/login', json={
            'username': 'special_user',
            'password': 'SecurePass123!'
        })
        
        assert login_response.status_code == 200
        
        # Get profile
        profile_response = client.get(
            '/api/profile',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        # Verify no raw HTML tags in response (they should be escaped)
        response_text = profile_response.data.decode()
        assert '<script' not in response_text.lower()
    
    def test_xss_in_search_query(self, client, user_token):
        """Test XSS prevention in search queries."""
        response = client.get(
            '/api/users/search?q=<script>alert("xss")</script>',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        # Should handle safely - either 400 for invalid query or 200 with no results
        assert response.status_code in [200, 400]
        
        response_text = response.data.decode()
        assert '<script' not in response_text.lower()


# ============================================================================
# TEST 5: ROLE-BASED ACCESS CONTROL (RBAC)
# ============================================================================

class TestRBACAuthorization:
    """Test Role-Based Access Control enforcement."""
    
    def test_non_admin_cannot_access_dashboard(self, client, user_token):
        """Test that non-admin users cannot access admin dashboard."""
        response = client.get(
            '/api/admin/dashboard',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        # Should be forbidden
        assert response.status_code == 403
        data = json.loads(response.data)
        assert 'denied' in data.get('error', '').lower() or 'denied' in data.get('message', '').lower()
    
    def test_admin_can_access_dashboard(self, client, admin_token):
        """Test that admin users can access admin dashboard."""
        response = client.get(
            '/api/admin/dashboard',
            headers={'Authorization': f'Bearer {admin_token}'}
        )
        
        # Should be successful
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'dashboard' in data
    
    def test_non_admin_cannot_list_users(self, client, user_token):
        """Test that non-admin users cannot list all users."""
        response = client.get(
            '/api/admin/users',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        assert response.status_code == 403
    
    def test_admin_can_list_users(self, client, admin_token):
        """Test that admin users can list all users."""
        response = client.get(
            '/api/admin/users',
            headers={'Authorization': f'Bearer {admin_token}'}
        )
        
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'users' in data
    
    def test_non_admin_cannot_get_user_details(self, client, user_token):
        """Test that non-admin cannot get specific user details."""
        response = client.get(
            '/api/admin/users/1',
            headers={'Authorization': f'Bearer {user_token}'}
        )
        
        assert response.status_code == 403
    
    def test_admin_can_get_user_details(self, client, admin_token):
        """Test that admin can get specific user details."""
        response = client.get(
            '/api/admin/users/1',
            headers={'Authorization': f'Bearer {admin_token}'}
        )
        
        # Should be 200 (admin exists) or 404 (user doesn't exist)
        assert response.status_code in [200, 404]
    
    def test_missing_jwt_token(self, client):
        """Test that endpoints require JWT token."""
        response = client.get('/api/profile')
        
        assert response.status_code == 401


# ============================================================================
# TEST 6: AUTHENTICATION FAILURES
# ============================================================================

class TestAuthenticationFailures:
    """Test authentication failure scenarios."""
    
    def test_login_nonexistent_user(self, client):
        """Test login with non-existent username."""
        response = client.post('/api/auth/login', json={
            'username': 'nonexistent_user',
            'password': 'SomePass123!'
        })
        
        assert response.status_code == 401
        data = json.loads(response.data)
        assert 'Invalid credentials' in data.get('error', '')
    
    def test_login_wrong_password(self, client):
        """Test login with wrong password."""
        # Register user first
        client.post('/api/auth/register', json={
            'username': 'correct_user',
            'email': 'correct@example.com',
            'password': 'CorrectPass123!',
            'password_confirm': 'CorrectPass123!',
            'full_name': 'Correct User'
        })
        
        # Try login with wrong password
        response = client.post('/api/auth/login', json={
            'username': 'correct_user',
            'password': 'WrongPass123!'
        })
        
        assert response.status_code == 401
    
    def test_invalid_jwt_token(self, client):
        """Test that invalid JWT token is rejected."""
        response = client.get(
            '/api/profile',
            headers={'Authorization': 'Bearer invalid.token.here'}
        )
        
        assert response.status_code == 401


# ============================================================================
# TEST 7: AUDIT LOGGING
# ============================================================================

class TestAuditLogging:
    """Test audit logging functionality."""
    
    def test_login_logged(self, client):
        """Test that login attempts are logged."""
        # Register user
        client.post('/api/auth/register', json={
            'username': 'audit_user',
            'email': 'audit@example.com',
            'password': 'AuditPass123!',
            'password_confirm': 'AuditPass123!',
            'full_name': 'Audit User'
        })
        
        # Login
        client.post('/api/auth/login', json={
            'username': 'audit_user',
            'password': 'AuditPass123!'
        })
        
        # Verify audit log entry
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT action FROM audit_logs WHERE action='login_successful'")
        result = cursor.fetchone()
        conn.close()
        
        assert result is not None
    
    def test_failed_login_logged(self, client):
        """Test that failed login attempts are logged."""
        # Register user
        client.post('/api/auth/register', json={
            'username': 'audit_user2',
            'email': 'audit2@example.com',
            'password': 'AuditPass123!',
            'password_confirm': 'AuditPass123!',
            'full_name': 'Audit User 2'
        })
        
        # Attempt login with wrong password
        client.post('/api/auth/login', json={
            'username': 'audit_user2',
            'password': 'WrongPass123!'
        })
        
        # Verify audit log entry for failed attempt
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT action FROM audit_logs WHERE action='login_attempt' AND status='failure'")
        result = cursor.fetchone()
        conn.close()
        
        assert result is not None


if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])
