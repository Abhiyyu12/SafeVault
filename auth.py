"""
Authentication and Authorization Module
=========================================
This module implements:
- JWT-based authentication
- Role-Based Access Control (RBAC)
- Login/Register endpoints
- Secure decorators for route protection

SECURITY FEATURES:
1. JWT tokens with expiration
2. Password hashing with werkzeug
3. RBAC with @require_role decorator
4. Proper error handling (no stack traces)
5. Audit logging for auth events
"""

from flask import request, jsonify, current_app
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, 
    get_jwt_identity, get_jwt
)
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
from typing import Callable, Optional, Tuple
import html
from datetime import timedelta

from models import UserModel, AuditLog, init_db
from validators import (
    RegisterSchema, LoginSchema, validate_input, 
    UpdateProfileSchema, SearchSchema
)


def init_auth(app):
    """
    Initialize JWT authentication for the Flask app.
    
    Args:
        app: Flask application instance
    """
    # JWT Configuration
    app.config['JWT_SECRET_KEY'] = app.config.get(
        'JWT_SECRET_KEY', 
        'dev-secret-key-change-in-production'
    )
    app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=1)
    
    jwt = JWTManager(app)
    
    return jwt


def require_role(*allowed_roles: str) -> Callable:
    """
    Decorator to protect routes with RBAC (Role-Based Access Control).
    
    SECURITY: This decorator ensures only users with specified roles
    can access protected endpoints.
    
    Example:
        @app.route('/admin/dashboard')
        @jwt_required()
        @require_role('admin')
        def admin_dashboard():
            return {'message': 'Admin only'}
    
    Args:
        *allowed_roles: Roles that are allowed to access the endpoint
        
    Returns:
        Callable: Decorator function
    """
    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            claims = get_jwt()
            user_role = claims.get('role', 'user')
            
            # Check if user's role is in allowed roles
            if user_role not in allowed_roles:
                AuditLog.log_action(
                    user_id=get_jwt_identity(),
                    action='unauthorized_access',
                    resource=request.path,
                    status='failure',
                    ip_address=request.remote_addr
                )
                return jsonify({'error': 'Access denied'}), 403
            
            # Log successful authorization
            AuditLog.log_action(
                user_id=get_jwt_identity(),
                action='access_granted',
                resource=request.path,
                status='success',
                ip_address=request.remote_addr
            )
            
            return fn(*args, **kwargs)
        
        return wrapper
    
    return decorator


def register_user(username: str, email: str, password: str, 
                  full_name: str) -> Tuple[dict, int]:
    """
    Register a new user with validated input.
    
    SECURITY FLOW:
    1. Validate input with Marshmallow schema
    2. Check for existing user
    3. Hash password with werkzeug
    4. Store in database with parameterized query
    5. Log audit trail
    
    Args:
        username: User's username
        email: User's email
        password: User's plaintext password (will be hashed)
        full_name: User's full name
        
    Returns:
        tuple: (response_dict, status_code)
    """
    # Step 1: Validate input using Marshmallow
    schema = RegisterSchema()
    is_valid, data, error_msg = validate_input({
        'username': username,
        'email': email,
        'password': password,
        'password_confirm': password,
        'full_name': full_name
    }, schema)
    
    if not is_valid:
        AuditLog.log_action(
            user_id=None,
            action='registration_attempt',
            resource='user_registration',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Validation failed', 'details': error_msg}, 400
    
    # Step 2: Check if user already exists
    if UserModel.get_user_by_username(data['username']):
        AuditLog.log_action(
            user_id=None,
            action='registration_attempt',
            resource='user_registration',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Username already exists'}, 409
    
    if UserModel.get_user_by_email(data['email']):
        AuditLog.log_action(
            user_id=None,
            action='registration_attempt',
            resource='user_registration',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Email already registered'}, 409
    
    # Step 3: Hash password securely
    # SECURITY: Using werkzeug's generate_password_hash with PBKDF2
    # Never store plaintext passwords
    password_hash = generate_password_hash(data['password'], method='pbkdf2:sha256')
    
    # Step 4: Create user in database with parameterized query
    user_id = UserModel.create_user(
        username=data['username'],
        email=data['email'],
        password_hash=password_hash,
        full_name=data['full_name'],
        role='user'
    )
    
    if not user_id:
        AuditLog.log_action(
            user_id=None,
            action='registration_attempt',
            resource='user_registration',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Registration failed'}, 500
    
    # Step 5: Log successful registration
    AuditLog.log_action(
        user_id=user_id,
        action='user_registered',
        resource='user_registration',
        status='success',
        ip_address=request.remote_addr
    )
    
    return {
        'message': 'User registered successfully',
        'user_id': user_id,
        'username': data['username']
    }, 201


def login_user(username: str, password: str) -> Tuple[dict, int]:
    """
    Authenticate user and return JWT token.
    
    SECURITY FLOW:
    1. Validate input format
    2. Query database (using parameterized query)
    3. Verify password hash (prevents timing attacks indirectly)
    4. Generate JWT token with user role
    5. Log successful/failed login
    
    Args:
        username: User's username
        password: User's plaintext password
        
    Returns:
        tuple: (response_dict, status_code)
    """
    # Step 1: Validate input format
    schema = LoginSchema()
    is_valid, data, error_msg = validate_input({
        'username': username,
        'password': password
    }, schema)
    
    if not is_valid:
        AuditLog.log_action(
            user_id=None,
            action='login_attempt',
            resource='authentication',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Invalid credentials'}, 401
    
    # Step 2: Query user from database (parameterized query)
    user = UserModel.get_user_by_username(data['username'])
    
    if not user:
        AuditLog.log_action(
            user_id=None,
            action='login_attempt',
            resource='authentication',
            status='failure',
            ip_address=request.remote_addr
        )
        # Generic error message to prevent username enumeration
        return {'error': 'Invalid credentials'}, 401
    
    # Step 3: Verify password hash
    # SECURITY: check_password_hash handles secure comparison
    if not check_password_hash(user['password_hash'], data['password']):
        AuditLog.log_action(
            user_id=user['id'],
            action='login_attempt',
            resource='authentication',
            status='failure',
            ip_address=request.remote_addr
        )
        return {'error': 'Invalid credentials'}, 401
    
    # Step 4: Generate JWT token
    access_token = create_access_token(
        identity=user['id'],
        additional_claims={'role': user['role']}
    )
    
    # Step 5: Log successful login
    AuditLog.log_action(
        user_id=user['id'],
        action='login_successful',
        resource='authentication',
        status='success',
        ip_address=request.remote_addr
    )
    
    return {
        'message': 'Login successful',
        'access_token': access_token,
        'user': {
            'id': user['id'],
            'username': html.escape(user['username']),
            'email': html.escape(user['email']),
            'role': user['role']
        }
    }, 200


def get_current_user() -> Optional[dict]:
    """
    Get current authenticated user from JWT token.
    
    SECURITY: This function extracts user info from JWT claims
    and validates the user still exists in database.
    
    Returns:
        dict: Current user data or None if not found
    """
    try:
        user_id = get_jwt_identity()
        user = UserModel.get_user_by_id(user_id)
        return user
    except:
        return None


def update_user_profile(user_id: int, full_name: Optional[str] = None) -> Tuple[dict, int]:
    """
    Update user profile information.
    
    SECURITY: 
    - Validates input with schema
    - Uses parameterized query
    - Returns only safe user data
    
    Args:
        user_id: User ID to update
        full_name: New full name (optional)
        
    Returns:
        tuple: (response_dict, status_code)
    """
    # Validate input
    schema = UpdateProfileSchema()
    is_valid, data, error_msg = validate_input({
        'full_name': full_name or ''
    }, schema)
    
    if not is_valid:
        return {'error': 'Validation failed', 'details': error_msg}, 400
    
    # Get current user
    user = UserModel.get_user_by_id(user_id)
    if not user:
        return {'error': 'User not found'}, 404
    
    # Update only allowed fields
    update_data = {}
    if full_name:
        update_data['full_name'] = data['full_name']
    
    if not update_data:
        return {'error': 'No fields to update'}, 400
    
    # Update using parameterized query
    success = UserModel.update_user(user_id, **update_data)
    
    if not success:
        return {'error': 'Update failed'}, 500
    
    # Log the update
    AuditLog.log_action(
        user_id=user_id,
        action='profile_updated',
        resource=f'user_{user_id}',
        status='success',
        ip_address=request.remote_addr
    )
    
    # Return updated user data
    updated_user = UserModel.get_user_by_id(user_id)
    
    return {
        'message': 'Profile updated successfully',
        'user': {
            'id': updated_user['id'],
            'username': html.escape(updated_user['username']),
            'email': html.escape(updated_user['email']),
            'full_name': html.escape(updated_user['full_name']),
            'role': updated_user['role']
        }
    }, 200


def search_users_secure(search_term: str) -> Tuple[dict, int]:
    """
    Search users securely with input validation and XSS prevention.
    
    SECURITY:
    - Validates search term with Marshmallow
    - Uses parameterized query in database
    - Escapes output with html.escape
    - Limits results
    
    Args:
        search_term: Search query
        
    Returns:
        tuple: (response_dict, status_code)
    """
    # Validate search input
    schema = SearchSchema()
    is_valid, data, error_msg = validate_input({
        'query': search_term
    }, schema)
    
    if not is_valid:
        return {'error': 'Invalid search query'}, 400
    
    # Search using parameterized query
    results = UserModel.search_users(data['query'])
    
    # Escape output to prevent XSS
    safe_results = []
    for user in results:
        safe_results.append({
            'id': user['id'],
            'username': html.escape(user['username']),
            'email': html.escape(user['email']),
            'full_name': html.escape(user['full_name']),
            'role': user['role']
        })
    
    return {
        'query': html.escape(search_term),
        'results': safe_results,
        'count': len(safe_results)
    }, 200
