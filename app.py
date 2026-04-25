"""
SafeVault - Production-Ready Security Capstone Project
======================================================
A Flask-based authentication and authorization system demonstrating:
- Secure user registration and login with JWT
- Role-Based Access Control (RBAC)
- SQL injection prevention with parameterized queries
- XSS prevention with input validation and output escaping
- Comprehensive error handling
- Audit logging for security tracking

SECURITY HIGHLIGHTS:
1. All database queries use parameterized queries (? placeholders)
2. Input validation with Marshmallow before any processing
3. Output escaping with html.escape for all user content
4. Password hashing with werkzeug.security
5. JWT authentication with role-based access control
6. No sensitive error information leaked to clients
"""

from flask import Flask, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
import os
import html
from datetime import datetime

# Import security modules
from models import init_db, UserModel, AuditLog
from auth import (
    init_auth, register_user, login_user, 
    get_current_user, update_user_profile, 
    search_users_secure, require_role
)
from validators import SearchSchema, validate_input


def create_app(config=None):
    """
    Create and configure the Flask application.
    
    Args:
        config: Optional configuration dictionary
        
    Returns:
        Flask: Configured Flask application
    """
    app = Flask(__name__)
    
    # Load configuration
    if config:
        app.config.update(config)
    else:
        app.config['DEBUG'] = False
        app.config['ENV'] = 'production'
        app.config['JWT_SECRET_KEY'] = os.environ.get(
            'JWT_SECRET_KEY',
            'dev-key-change-in-production'
        )
    
    # Initialize database
    init_db()
    
    # Initialize JWT authentication
    init_auth(app)
    
    # Register error handlers
    register_error_handlers(app)
    
    # Register routes
    register_routes(app)
    
    return app


def register_error_handlers(app):
    """
    Register global error handlers.
    
    SECURITY: Error handlers ensure sensitive information is not exposed.
    Stack traces are never sent to clients.
    """
    
    @app.errorhandler(400)
    def bad_request(error):
        """Handle bad requests."""
        return jsonify({
            'error': 'Bad request',
            'message': 'The request was invalid'
        }), 400
    
    @app.errorhandler(401)
    def unauthorized(error):
        """Handle unauthorized access."""
        return jsonify({
            'error': 'Unauthorized',
            'message': 'Authentication required'
        }), 401
    
    @app.errorhandler(403)
    def forbidden(error):
        """Handle forbidden access."""
        return jsonify({
            'error': 'Forbidden',
            'message': 'You do not have permission to access this resource'
        }), 403
    
    @app.errorhandler(404)
    def not_found(error):
        """Handle not found errors."""
        return jsonify({
            'error': 'Not found',
            'message': 'The requested resource does not exist'
        }), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        """Handle internal server errors."""
        # Log the actual error internally, but don't expose to client
        print(f"Internal error: {str(error)}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'An unexpected error occurred'
        }), 500


def register_routes(app):
    """
    Register all application routes.
    
    SECURITY: Routes are protected with:
    - Input validation with Marshmallow
    - JWT authentication (@jwt_required)
    - RBAC with @require_role
    - Output escaping with html.escape
    - Parameterized queries in database operations
    """
    
    # ============================================================================
    # HEALTH CHECK ENDPOINTS
    # ============================================================================
    
    @app.route('/health', methods=['GET'])
    def health_check():
        """Health check endpoint for monitoring."""
        return jsonify({
            'status': 'healthy',
            'timestamp': datetime.utcnow().isoformat()
        }), 200
    
    @app.route('/api/status', methods=['GET'])
    def api_status():
        """API status endpoint."""
        return jsonify({
            'service': 'SafeVault',
            'version': '1.0.0',
            'status': 'operational'
        }), 200
    
    # ============================================================================
    # AUTHENTICATION ENDPOINTS
    # ============================================================================
    
    @app.route('/api/auth/register', methods=['POST'])
    def register():
        """
        Register a new user.
        
        SECURITY:
        - Validates all input with Marshmallow
        - Hashes password with werkzeug
        - Checks for duplicate usernames/emails
        - Uses parameterized queries
        - Logs audit trail
        
        Request JSON:
        {
            "username": "john_doe",
            "email": "john@example.com",
            "password": "SecurePass123!",
            "password_confirm": "SecurePass123!",
            "full_name": "John Doe"
        }
        
        Returns:
            JSON response with user_id or error message
        """
        try:
            data = request.get_json() or {}
            
            response, status_code = register_user(
                username=data.get('username', ''),
                email=data.get('email', ''),
                password=data.get('password', ''),
                full_name=data.get('full_name', '')
            )
            
            return jsonify(response), status_code
        
        except Exception as e:
            # Log error internally, return generic message to client
            print(f"Registration error: {str(e)}")
            return jsonify({
                'error': 'Registration failed',
                'message': 'An error occurred during registration'
            }), 500
    
    @app.route('/api/auth/login', methods=['POST'])
    def login():
        """
        Authenticate user and return JWT token.
        
        SECURITY:
        - Validates credentials with Marshmallow
        - Verifies password hash securely
        - Generates JWT with role claim
        - Logs login attempts (success and failure)
        
        Request JSON:
        {
            "username": "john_doe",
            "password": "SecurePass123!"
        }
        
        Returns:
            JSON response with JWT access_token or error message
        """
        try:
            data = request.get_json() or {}
            
            response, status_code = login_user(
                username=data.get('username', ''),
                password=data.get('password', '')
            )
            
            return jsonify(response), status_code
        
        except Exception as e:
            print(f"Login error: {str(e)}")
            return jsonify({
                'error': 'Login failed',
                'message': 'An error occurred during login'
            }), 500
    
    # ============================================================================
    # USER PROFILE ENDPOINTS
    # ============================================================================
    
    @app.route('/api/profile', methods=['GET'])
    @jwt_required()
    def get_profile():
        """
        Get current user's profile.
        
        SECURITY:
        - Requires JWT authentication
        - Returns escaped user data
        - Does not return password hash
        
        Returns:
            JSON response with user profile data
        """
        try:
            user = get_current_user()
            
            if not user:
                return jsonify({'error': 'User not found'}), 404
            
            return jsonify({
                'user': {
                    'id': user['id'],
                    'username': html.escape(user['username']),
                    'email': html.escape(user['email']),
                    'full_name': html.escape(user['full_name']),
                    'role': user['role'],
                    'created_at': user['created_at']
                }
            }), 200
        
        except Exception as e:
            print(f"Profile fetch error: {str(e)}")
            return jsonify({'error': 'Failed to retrieve profile'}), 500
    
    @app.route('/api/profile', methods=['PUT'])
    @jwt_required()
    def update_profile():
        """
        Update current user's profile.
        
        SECURITY:
        - Requires JWT authentication
        - Validates input with Marshmallow
        - Uses parameterized queries
        - Logs profile updates
        
        Request JSON:
        {
            "full_name": "John Smith"
        }
        
        Returns:
            JSON response with updated profile
        """
        try:
            user_id = get_jwt_identity()
            data = request.get_json() or {}
            
            response, status_code = update_user_profile(
                user_id=user_id,
                full_name=data.get('full_name')
            )
            
            return jsonify(response), status_code
        
        except Exception as e:
            print(f"Profile update error: {str(e)}")
            return jsonify({'error': 'Failed to update profile'}), 500
    
    # ============================================================================
    # USER SEARCH ENDPOINT
    # ============================================================================
    
    @app.route('/api/users/search', methods=['GET'])
    @jwt_required()
    def search_users():
        """
        Search for users by username or email.
        
        SECURITY:
        - Requires JWT authentication
        - Validates search query with Marshmallow
        - Uses parameterized queries
        - Escapes output to prevent XSS
        - Limits results to 50 users
        
        Query Parameters:
            q: Search query (1-50 characters)
        
        Returns:
            JSON response with matching users
        """
        try:
            search_term = request.args.get('q', '').strip()
            
            if not search_term:
                return jsonify({'error': 'Search query required'}), 400
            
            response, status_code = search_users_secure(search_term)
            
            return jsonify(response), status_code
        
        except Exception as e:
            print(f"Search error: {str(e)}")
            return jsonify({'error': 'Search failed'}), 500
    
    # ============================================================================
    # ADMIN ENDPOINTS (RBAC PROTECTED)
    # ============================================================================
    
    @app.route('/api/admin/dashboard', methods=['GET'])
    @jwt_required()
    @require_role('admin')
    def admin_dashboard():
        """
        Admin dashboard - restricted to admin role.
        
        SECURITY:
        - Requires JWT authentication
        - Requires admin role via @require_role decorator
        - Returns system statistics
        
        Returns:
            JSON response with admin dashboard data
        """
        try:
            user_count = len(UserModel.get_all_users())
            
            return jsonify({
                'dashboard': {
                    'title': 'Admin Dashboard',
                    'total_users': user_count,
                    'system_status': 'healthy'
                }
            }), 200
        
        except Exception as e:
            print(f"Dashboard error: {str(e)}")
            return jsonify({'error': 'Dashboard unavailable'}), 500
    
    @app.route('/api/admin/users', methods=['GET'])
    @jwt_required()
    @require_role('admin')
    def admin_list_users():
        """
        List all users - restricted to admin role.
        
        SECURITY:
        - Requires JWT authentication
        - Requires admin role
        - Returns escaped user data
        - Does not return password hashes
        
        Returns:
            JSON response with list of users
        """
        try:
            users = UserModel.get_all_users(limit=100)
            
            safe_users = []
            for user in users:
                safe_users.append({
                    'id': user['id'],
                    'username': html.escape(user['username']),
                    'email': html.escape(user['email']),
                    'full_name': html.escape(user['full_name']),
                    'role': user['role'],
                    'created_at': user['created_at']
                })
            
            return jsonify({
                'users': safe_users,
                'count': len(safe_users)
            }), 200
        
        except Exception as e:
            print(f"Users list error: {str(e)}")
            return jsonify({'error': 'Failed to retrieve users'}), 500
    
    @app.route('/api/admin/users/<int:user_id>', methods=['GET'])
    @jwt_required()
    @require_role('admin')
    def admin_get_user(user_id: int):
        """
        Get specific user details - restricted to admin role.
        
        SECURITY:
        - Requires JWT authentication
        - Requires admin role
        - Validates user_id as integer
        - Uses parameterized query
        
        Returns:
            JSON response with user details
        """
        try:
            user = UserModel.get_user_by_id(user_id)
            
            if not user:
                return jsonify({'error': 'User not found'}), 404
            
            return jsonify({
                'user': {
                    'id': user['id'],
                    'username': html.escape(user['username']),
                    'email': html.escape(user['email']),
                    'full_name': html.escape(user['full_name']),
                    'role': user['role'],
                    'created_at': user['created_at']
                }
            }), 200
        
        except Exception as e:
            print(f"Get user error: {str(e)}")
            return jsonify({'error': 'Failed to retrieve user'}), 500
    
    @app.route('/api/admin/audit-logs/<int:user_id>', methods=['GET'])
    @jwt_required()
    @require_role('admin')
    def admin_get_audit_logs(user_id: int):
        """
        Get audit logs for a user - restricted to admin role.
        
        SECURITY:
        - Requires JWT authentication
        - Requires admin role
        - Uses parameterized queries
        - Logs access to audit logs
        
        Returns:
            JSON response with audit log entries
        """
        try:
            logs = AuditLog.get_user_logs(user_id, limit=100)
            
            return jsonify({
                'user_id': user_id,
                'logs': logs,
                'count': len(logs)
            }), 200
        
        except Exception as e:
            print(f"Audit logs error: {str(e)}")
            return jsonify({'error': 'Failed to retrieve audit logs'}), 500
    
    return app


if __name__ == '__main__':
    # Create the application
    app = create_app()
    
    # Run with basic security settings
    # NOTE: In production, use a production WSGI server like Gunicorn
    app.run(
        host='127.0.0.1',
        port=5000,
        debug=False,
        use_reloader=False
    )
