"""
Input Validation with Marshmallow
===================================
This module implements strict input validation using Marshmallow schemas.
All user input is validated BEFORE database operations to prevent:
- SQL Injection (invalid data types/formats)
- XSS (proper data structure)
- Business logic violations (password policies, email format)

SECURITY NOTE: Validation happens at the application layer before any
database queries are constructed.
"""

from marshmallow import Schema, fields, validate, ValidationError, pre_load, post_load
import re
import html


class StrictEmail(fields.Email):
    """
    Enhanced email field with additional validation.
    Prevents common email-based injection attempts.
    """
    
    def _deserialize(self, value, attr, data, **kwargs):
        # Basic deserialization
        email = super()._deserialize(value, attr, data, **kwargs)
        
        # Additional checks
        if len(email) > 254:  # RFC 5321
            raise ValidationError("Email address too long")
        
        # Block common SQL injection patterns in email
        if any(char in email for char in ["';", "\"", "--", "/*", "*/"]):
            raise ValidationError("Invalid email format")
        
        return email.lower().strip()


class PasswordField(fields.String):
    """
    Enhanced password field with strict requirements.
    
    Requirements:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    
    def _deserialize(self, value, attr, data, **kwargs):
        if not value:
            raise ValidationError("Password is required")
        
        if len(value) < 8:
            raise ValidationError("Password must be at least 8 characters long")
        
        if len(value) > 128:
            raise ValidationError("Password too long (max 128 characters)")
        
        if not re.search(r'[A-Z]', value):
            raise ValidationError("Password must contain at least one uppercase letter")
        
        if not re.search(r'[a-z]', value):
            raise ValidationError("Password must contain at least one lowercase letter")
        
        if not re.search(r'\d', value):
            raise ValidationError("Password must contain at least one digit")
        
        if not re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', value):
            raise ValidationError("Password must contain at least one special character")
        
        return value


class UsernameField(fields.String):
    """
    Strict username validation.
    
    Requirements:
    - 3-32 characters
    - Only alphanumeric and underscores
    - No special characters that could be used in injection
    """
    
    def _deserialize(self, value, attr, data, **kwargs):
        if not value:
            raise ValidationError("Username is required")
        
        value = value.strip()
        
        if len(value) < 3:
            raise ValidationError("Username must be at least 3 characters")
        
        if len(value) > 32:
            raise ValidationError("Username must not exceed 32 characters")
        
        if not re.match(r'^[a-zA-Z0-9_]+$', value):
            raise ValidationError("Username can only contain letters, numbers, and underscores")
        
        return value


class FullNameField(fields.String):
    """
    Full name validation with XSS prevention.
    """
    
    def _deserialize(self, value, attr, data, **kwargs):
        if not value:
            raise ValidationError("Full name is required")
        
        value = value.strip()
        
        if len(value) < 2:
            raise ValidationError("Full name must be at least 2 characters")
        
        if len(value) > 100:
            raise ValidationError("Full name must not exceed 100 characters")
        
        # Allow letters, spaces, hyphens, apostrophes only
        if not re.match(r"^[a-zA-Z\s\-']+$", value):
            raise ValidationError("Full name contains invalid characters")
        
        # Prevent excessive special characters
        if value.count('-') > 2 or value.count("'") > 1:
            raise ValidationError("Full name format is invalid")
        
        return value


class RegisterSchema(Schema):
    """
    Registration request validation schema.
    
    Validates:
    - username: unique, alphanumeric, 3-32 chars
    - email: valid RFC format, max 254 chars
    - password: strong password requirements
    - full_name: text only, no special characters
    """
    
    username = UsernameField(required=True)
    email = StrictEmail(required=True)
    password = PasswordField(required=True)
    password_confirm = fields.String(required=True)
    full_name = FullNameField(required=True)
    
    @pre_load
    def process_input(self, data, **kwargs):
        """Sanitize and normalize input before validation."""
        return {
            'username': data.get('username', '').strip() if data.get('username') else '',
            'email': data.get('email', '').strip() if data.get('email') else '',
            'password': data.get('password', '') if data.get('password') else '',
            'password_confirm': data.get('password_confirm', '') if data.get('password_confirm') else '',
            'full_name': data.get('full_name', '').strip() if data.get('full_name') else '',
        }
    
    @post_load
    def validate_password_match(self, data, **kwargs):
        """Ensure passwords match."""
        if data['password'] != data['password_confirm']:
            raise ValidationError({'password_confirm': 'Passwords do not match'})
        
        del data['password_confirm']  # Remove confirmation from returned data
        return data


class LoginSchema(Schema):
    """
    Login request validation schema.
    
    Validates:
    - username: required
    - password: required
    """
    
    username = UsernameField(required=True)
    password = fields.String(required=True, validate=validate.Length(min=1, max=128))
    
    @pre_load
    def process_input(self, data, **kwargs):
        """Sanitize input."""
        return {
            'username': data.get('username', '').strip() if data.get('username') else '',
            'password': data.get('password', '') if data.get('password') else '',
        }


class UpdateProfileSchema(Schema):
    """
    Update user profile validation schema.
    """
    
    full_name = FullNameField(required=False)
    
    @pre_load
    def process_input(self, data, **kwargs):
        """Sanitize input."""
        return {
            'full_name': data.get('full_name', '').strip() if data.get('full_name') else None,
        }


class SearchSchema(Schema):
    """
    Search query validation schema.
    
    Prevents injection through search parameters.
    """
    
    query = fields.String(
        required=True,
        validate=validate.Length(min=1, max=50),
        description="Search query"
    )
    
    @pre_load
    def process_input(self, data, **kwargs):
        """Sanitize search input."""
        return {
            'query': data.get('query', '').strip() if data.get('query') else '',
        }
    
    @post_load
    def validate_query(self, data, **kwargs):
        """Additional validation for search query."""
        query = data['query']
        
        # Block common SQL keywords that could indicate injection
        dangerous_keywords = ['union', 'select', 'insert', 'update', 'delete', 'drop', '--', '/*']
        if any(keyword in query.lower() for keyword in dangerous_keywords):
            raise ValidationError({'query': 'Invalid search query'})
        
        return data


class UserResponseSchema(Schema):
    """
    User response schema - sanitized output.
    Never returns sensitive information.
    """
    
    id = fields.Int()
    username = fields.Str()
    email = fields.Email()
    full_name = fields.Str()
    role = fields.Str()
    created_at = fields.Str()


class ErrorSchema(Schema):
    """
    Error response schema.
    Ensures consistent error formatting without leaking sensitive info.
    """
    
    error = fields.Str()
    message = fields.Str()
    details = fields.Dict()


def validate_input(data: dict, schema: Schema) -> tuple[bool, dict, str]:
    """
    Validate input against a schema.
    
    Args:
        data: Input data to validate
        schema: Marshmallow schema to validate against
        
    Returns:
        tuple: (is_valid, validated_data, error_message)
    """
    try:
        validated = schema.load(data)
        return True, validated, ""
    except ValidationError as e:
        # Return validation errors without exposing system details
        error_messages = []
        for field, messages in e.messages.items():
            if isinstance(messages, list):
                error_messages.append(f"{field}: {', '.join(messages)}")
            else:
                error_messages.append(f"{field}: {messages}")
        
        return False, {}, "; ".join(error_messages)
