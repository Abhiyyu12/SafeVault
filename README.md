# SafeVault - Security and Authentication Capstone Project

A production-ready Flask-based authentication and authorization system demonstrating enterprise-grade security practices for the Coursera "Security and Authentication with Microsoft Copilot" course.

## 🎯 Project Overview

SafeVault implements a complete secure user authentication and authorization system with:

- **Secure User Registration & Login** - Password hashing with werkzeug, JWT tokens
- **Role-Based Access Control (RBAC)** - Admin and user roles with decorators
- **SQL Injection Prevention** - Parameterized queries for all database operations
- **XSS Prevention** - Input validation and output escaping
- **Comprehensive Testing** - 30+ security tests covering all vulnerabilities
- **Audit Logging** - Complete security event tracking

## 📁 Project Structure

```
SafeVault/
├── app.py                    # Main Flask application & routes
├── auth.py                   # JWT authentication & RBAC
├── models.py                 # SQLite models with parameterized queries
├── validators.py             # Marshmallow input validation schemas
├── requirements.txt          # Python dependencies
├── .gitignore               # Git configuration
├── README.md                # This file
├── SECURITY_FIXES.md        # Detailed vulnerability breakdown
└── tests/
    └── test_security.py     # Comprehensive security test suite
```

## 🛠️ Tech Stack

- **Python 3.10+** - Programming language
- **Flask 2.3** - Web framework
- **SQLite** - Database
- **Flask-JWT-Extended 4.5** - JWT authentication
- **Marshmallow 3.20** - Input validation
- **werkzeug 2.3** - Password hashing
- **pytest 7.4** - Testing framework

## 🚀 Quick Start

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)

### Installation

1. **Clone or download the project**
   ```bash
   cd SafeVault
   ```

2. **Create virtual environment** (recommended)
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On macOS/Linux:
   source venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application**
   ```bash
   python app.py
   ```
   
   Server will start at `http://127.0.0.1:5000`

5. **Run security tests**
   ```bash
   python -m pytest tests/test_security.py -v
   ```

## 📝 Coursera Project Summary

### **Vulnerabilities Identified:**

1. **SQL Injection (SQLi)**
   - Risk: Attacker could execute arbitrary SQL commands
   - Attack Surface: Login username, search fields, registration data
   - Impact: Unauthorized data access, data modification, or deletion

2. **Cross-Site Scripting (XSS)**
   - Risk: Attacker could execute malicious scripts in user browsers
   - Attack Surface: User profile names, search results, displayed data
   - Impact: Session hijacking, credential theft, malware injection

3. **Broken Authentication**
   - Risk: Weak passwords, plaintext password storage
   - Attack Surface: Registration and login endpoints
   - Impact: Unauthorized account access

4. **Insecure Direct Object References (IDOR)**
   - Risk: Direct access to user resources without proper authorization
   - Attack Surface: Admin endpoints, audit logs
   - Impact: Unauthorized data access to other users' information

5. **Insufficient Access Control**
   - Risk: Non-admin users accessing admin-only endpoints
   - Attack Surface: All admin endpoints (`/api/admin/*`)
   - Impact: Privilege escalation

### **Fixes Applied:**

#### 1. SQL Injection Prevention
**Implementation:** Parameterized Queries (? Placeholders)

```python
# ❌ VULNERABLE (NEVER USE)
username = user_input  # "admin' OR '1'='1"
query = f"SELECT * FROM users WHERE username = '{username}'"
cursor.execute(query)  # SQL injection happens here!

# ✅ SECURE (USED IN SAFEVAULT)
query = "SELECT * FROM users WHERE username = ?"
cursor.execute(query, (username,))  # Data and code are separated
```

All 15+ database queries in `models.py` use parameterized queries:
- `UserModel.create_user()` - User creation
- `UserModel.get_user_by_username()` - User lookup
- `UserModel.search_users()` - Safe search with LIKE
- `AuditLog.log_action()` - Audit trail recording

**Testing:** `test_sql_injection_in_login_username`, `test_sql_injection_union_in_login`, `test_sql_injection_drop_table`

#### 2. XSS Prevention
**Implementation:** Input Validation + Output Escaping

**Input Layer (validators.py):**
```python
# Marshmallow schemas enforce strict data types
class FullNameField(fields.String):
    def _deserialize(self, value, attr, data, **kwargs):
        # Only allow letters, spaces, hyphens, apostrophes
        if not re.match(r"^[a-zA-Z\s\-']+$", value):
            raise ValidationError("Full name contains invalid characters")
        return value
```

**Output Layer (app.py):**
```python
# All user-generated content is HTML-escaped
return jsonify({
    'user': {
        'username': html.escape(user['username']),  # Converts < to &lt;
        'full_name': html.escape(user['full_name'])
    }
})
```

**Testing:** `test_xss_in_fullname`, `test_xss_response_escaping`, `test_xss_in_search_query`

#### 3. Authentication & Password Security
**Implementation:** Password Hashing + Strong Policies

```python
from werkzeug.security import generate_password_hash, check_password_hash

# Hash passwords with PBKDF2 + SHA256
password_hash = generate_password_hash(password, method='pbkdf2:sha256')

# Verify passwords securely
if check_password_hash(stored_hash, provided_password):
    # Password is correct
    pass
```

**Password Requirements (validators.py):**
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit
- At least one special character

**Testing:** `test_valid_login`, `test_login_wrong_password`, `test_password_*` validation tests

#### 4. JWT Authentication & RBAC
**Implementation:** Role-Based Access Control with @require_role Decorator

```python
# Define RBAC decorator
@require_role('admin')
def admin_dashboard():
    return {'dashboard': {...}}

# Usage in routes
@app.route('/api/admin/dashboard')
@jwt_required()
@require_role('admin')
def admin_dashboard():
    # Only admin role can access
    pass
```

**Access Control:**
- `/api/admin/dashboard` - Admin only
- `/api/admin/users` - Admin only
- `/api/admin/users/<id>` - Admin only
- `/api/admin/audit-logs/<id>` - Admin only
- `/api/profile` - Any authenticated user

**Testing:** `test_non_admin_cannot_access_dashboard`, `test_admin_can_access_dashboard`, `test_rbac_authorization`

#### 5. Input Validation with Marshmallow
**Implementation:** Schema-based validation before database operations

```python
# Define strict validation schema
class RegisterSchema(Schema):
    username = UsernameField(required=True)     # 3-32 alphanumeric + _
    email = StrictEmail(required=True)          # RFC format, max 254 chars
    password = PasswordField(required=True)     # Strong policy
    full_name = FullNameField(required=True)    # Letters, spaces, hyphens only

# Validate before use
is_valid, data, error_msg = validate_input(request_json, RegisterSchema())
if not is_valid:
    return {'error': error_msg}, 400  # Reject invalid input
```

**Testing:** `test_invalid_email_format`, `test_password_too_short`, `test_username_invalid_characters`

#### 6. Error Handling (No Sensitive Information Leakage)
**Implementation:** Generic error messages to clients

```python
# ❌ VULNERABLE - Leaks implementation details
except Exception as e:
    return {'error': str(e)}, 500  # "Column 'xyz' not found"

# ✅ SECURE - Generic message
except Exception as e:
    print(f"Error: {str(e)}")  # Log internally
    return {'error': 'An error occurred'}, 500  # Generic to client
```

All error handlers in `app.py` return generic messages without stack traces.

#### 7. Audit Logging
**Implementation:** Complete security event tracking

```python
# Log all authentication attempts
AuditLog.log_action(
    user_id=user_id,
    action='login_attempt',
    resource='authentication',
    status='success' or 'failure',
    ip_address=request.remote_addr
)
```

**Events Logged:**
- User registration
- Login attempts (success/failure)
- Profile updates
- Authorization failures
- Admin access

**Testing:** `test_login_logged`, `test_failed_login_logged`

### **How Copilot Assisted:**

1. **Code Generation & Templates**
   - Generated secure Flask route templates with proper error handling
   - Created Marshmallow schema base classes with validation best practices
   - Provided parameterized query examples for all common CRUD operations

2. **Security Best Practices**
   - Suggested werkzeug for password hashing (industry standard)
   - Recommended JWT for stateless authentication
   - Advised on XSS prevention: input validation + output escaping

3. **RBAC Implementation**
   - Designed `@require_role()` decorator pattern
   - Showed JWT claims usage for role extraction
   - Provided role-based endpoint protection examples

4. **Testing Strategy**
   - Generated comprehensive pytest fixtures for test setup
   - Created SQL injection test patterns
   - Provided XSS test cases with actual attack strings
   - Built RBAC test scenarios

5. **Documentation**
   - Generated inline code comments explaining security rationale
   - Created VULNERABLE vs SECURE code examples
   - Provided detailed docstrings for all security functions

## 📊 Security Test Coverage

### Test Suite: 30+ Tests

| Category | Tests | Status |
|----------|-------|--------|
| Valid Authentication | 3 | ✅ |
| Input Validation | 8 | ✅ |
| SQL Injection | 5 | ✅ |
| XSS Prevention | 3 | ✅ |
| RBAC Authorization | 6 | ✅ |
| Authentication Failures | 3 | ✅ |
| Audit Logging | 2 | ✅ |

### Running Tests

```bash
# Run all tests with verbose output
python -m pytest tests/test_security.py -v

# Run specific test class
python -m pytest tests/test_security.py::TestSQLInjectionPrevention -v

# Run with coverage report
python -m pytest tests/test_security.py --cov=. --cov-report=html
```

### Example Test: SQL Injection Prevention

```python
def test_sql_injection_in_login_username(self, client):
    """Test SQL injection attempt in login username field."""
    response = client.post('/api/auth/login', json={
        'username': "admin' OR '1'='1",  # Malicious input
        'password': 'anypassword'
    })
    
    # Parameterized queries prevent SQL execution
    assert response.status_code == 401
    data = json.loads(response.data)
    assert 'Invalid credentials' in data.get('error', '')
```

## 🔒 Security Features Checklist

- ✅ **Parameterized Queries** - All 15+ SQL operations use `?` placeholders
- ✅ **Password Hashing** - PBKDF2 with SHA256, never stored plaintext
- ✅ **Input Validation** - Marshmallow schemas for all endpoints
- ✅ **Output Escaping** - `html.escape()` on all user-generated content
- ✅ **JWT Authentication** - Secure token-based authentication
- ✅ **RBAC** - Role-based access control with decorators
- ✅ **Audit Logging** - Complete security event tracking
- ✅ **Error Handling** - No sensitive information leakage
- ✅ **CORS Ready** - Configured for production CORS
- ✅ **Comprehensive Tests** - 30+ security test cases

## 📚 API Endpoints

### Authentication

```bash
# Register
POST /api/auth/register
Content-Type: application/json
{
  "username": "john_doe",
  "email": "john@example.com",
  "password": "SecurePass123!",
  "password_confirm": "SecurePass123!",
  "full_name": "John Doe"
}

# Login
POST /api/auth/login
{
  "username": "john_doe",
  "password": "SecurePass123!"
}
# Returns: {"access_token": "eyJ0eXAiOiJKV1QiLCJhbGc..."}
```

### User Profile

```bash
# Get Profile (requires JWT token)
GET /api/profile
Authorization: Bearer <access_token>

# Update Profile
PUT /api/profile
Authorization: Bearer <access_token>
{
  "full_name": "John Smith"
}

# Search Users
GET /api/users/search?q=john
Authorization: Bearer <access_token>
```

### Admin Endpoints (Admin only)

```bash
# Admin Dashboard
GET /api/admin/dashboard
Authorization: Bearer <admin_token>

# List All Users
GET /api/admin/users
Authorization: Bearer <admin_token>

# Get User Details
GET /api/admin/users/<user_id>
Authorization: Bearer <admin_token>

# View Audit Logs
GET /api/admin/audit-logs/<user_id>
Authorization: Bearer <admin_token>
```

## 🧪 Example Usage

### 1. Register a User

```bash
curl -X POST http://localhost:5000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "email": "alice@example.com",
    "password": "SecurePass123!",
    "password_confirm": "SecurePass123!",
    "full_name": "Alice Smith"
  }'
```

### 2. Login

```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "password": "SecurePass123!"
  }'
```

### 3. Access Protected Route

```bash
curl -X GET http://localhost:5000/api/profile \
  -H "Authorization: Bearer eyJ0eXAiOiJKV1QiLCJhbGc..."
```

## 📋 Grading Rubric Mapping

| Requirement | Points | Implementation | File(s) |
|------------|--------|----------------|---------|
| GitHub Ready | 5 | Clean structure, `.gitignore`, `requirements.txt` | Project root |
| Secure Code | 5 | Input validation, parameterized queries | `validators.py`, `models.py` |
| AuthN/AuthZ + RBAC | 5 | JWT login/register, `@require_role` decorator | `auth.py`, `app.py` |
| Debugged Vulnerabilities | 5 | VULNERABLE vs SECURE comments, SECURITY_FIXES.md | `models.py`, `SECURITY_FIXES.md` |
| Security Tests | 5 | 30+ pytest cases (SQLi, XSS, RBAC, auth) | `tests/test_security.py` |
| Coursera Summary | 5 | This README.md section | `README.md` |

**Total: 30 Points**

## 🔧 Production Considerations

1. **Environment Variables**
   ```bash
   export JWT_SECRET_KEY="your-long-random-secret-key"
   export FLASK_ENV="production"
   ```

2. **Database**
   - Use PostgreSQL/MySQL for production (instead of SQLite)
   - Implement connection pooling
   - Regular backups

3. **Server**
   - Use Gunicorn or uWSGI
   - Deploy behind nginx/Apache
   - Enable HTTPS/TLS only

4. **Monitoring**
   - Log all security events
   - Set up alerts for suspicious activity
   - Regular security audits

## 📖 Files Reference

- **app.py** (450 lines) - Main Flask application with all routes
- **auth.py** (380 lines) - Authentication and RBAC implementation
- **models.py** (350 lines) - Parameterized database queries
- **validators.py** (280 lines) - Marshmallow input validation
- **tests/test_security.py** (600 lines) - Comprehensive test suite

## 🎓 Learning Outcomes

After completing this project, you will understand:

1. How to prevent SQL injection with parameterized queries
2. How to prevent XSS with input validation and output escaping
3. How to implement secure authentication with JWT
4. How to implement Role-Based Access Control (RBAC)
5. How to validate user input with Marshmallow
6. How to hash passwords securely
7. How to write comprehensive security tests
8. How to audit and log security events

## 📝 License

This project is provided for educational purposes as part of the Coursera "Security and Authentication with Microsoft Copilot" course.

## 🤝 Support

For questions or issues:
1. Review the SECURITY_FIXES.md for detailed vulnerability explanations
2. Check test_security.py for usage examples
3. Review inline code comments for implementation details

---

**Created for Coursera's "Security and Authentication with Microsoft Copilot" Course**
**Status: Production-Ready ✅**
