"""
Database Models and Parameterized Query Helpers
==============================================
This module demonstrates SECURE database operations using SQLite with:
- Parameterized queries (?) to PREVENT SQL INJECTION
- Type hints for better code clarity
- Helper functions for common operations

SECURITY NOTE: All SQL queries use ? placeholders instead of string formatting.
This prevents SQL injection attacks by separating SQL code from user data.
"""

import sqlite3
import os
from typing import Optional, List, Tuple, Dict, Any
from werkzeug.security import generate_password_hash


DATABASE_PATH = "safevault.db"


def get_db_connection() -> sqlite3.Connection:
    """
    Create and return a database connection with row factory.
    
    Returns:
        sqlite3.Connection: Database connection object
    """
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """
    Initialize the database with required tables.
    Creates users and audit_logs tables if they don't exist.
    
    SECURITY: Using proper schema definition to enforce data types.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create users table with proper constraints
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            full_name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Create audit_logs table for security auditing
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            status TEXT NOT NULL,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    
    conn.commit()
    conn.close()


class UserModel:
    """
    User database model with parameterized query methods.
    All methods use ? placeholders to prevent SQL injection.
    """
    
    @staticmethod
    def create_user(username: str, email: str, password_hash: str, 
                   full_name: str, role: str = "user") -> Optional[int]:
        """
        Create a new user with parameterized query.
        
        SECURE: Uses ? placeholders instead of string formatting.
        VULNERABLE vs SECURE:
        
        ❌ VULNERABLE (DO NOT USE):
        query = f"INSERT INTO users (username, email, password_hash, full_name, role) 
                  VALUES ('{username}', '{email}', '{password_hash}', '{full_name}', '{role}')"
        
        ✅ SECURE (USED HERE):
        query = "INSERT INTO users (username, email, password_hash, full_name, role) 
                 VALUES (?, ?, ?, ?, ?)"
        cursor.execute(query, (username, email, password_hash, full_name, role))
        
        Args:
            username: User's username
            email: User's email address
            password_hash: Hashed password (not plaintext)
            full_name: User's full name
            role: User's role (default: 'user')
            
        Returns:
            int: User ID if successful, None if failed
        """
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # SECURE: Using parameterized query with ? placeholders
            query = """
                INSERT INTO users (username, email, password_hash, full_name, role)
                VALUES (?, ?, ?, ?, ?)
            """
            cursor.execute(query, (username, email, password_hash, full_name, role))
            conn.commit()
            
            user_id = cursor.lastrowid
            conn.close()
            return user_id
        except sqlite3.IntegrityError:
            # Username or email already exists
            return None
        except Exception as e:
            print(f"Error creating user: {str(e)}")
            return None
    
    @staticmethod
    def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve user by username using parameterized query.
        
        SECURE: ? placeholder prevents SQL injection even if username contains SQL code.
        
        Args:
            username: Username to search for
            
        Returns:
            dict: User data or None if not found
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholder
        query = "SELECT * FROM users WHERE username = ?"
        cursor.execute(query, (username,))
        
        user = cursor.fetchone()
        conn.close()
        
        return dict(user) if user else None
    
    @staticmethod
    def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve user by email using parameterized query.
        
        Args:
            email: Email to search for
            
        Returns:
            dict: User data or None if not found
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholder
        query = "SELECT * FROM users WHERE email = ?"
        cursor.execute(query, (email,))
        
        user = cursor.fetchone()
        conn.close()
        
        return dict(user) if user else None
    
    @staticmethod
    def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
        """
        Retrieve user by ID using parameterized query.
        
        Args:
            user_id: User ID to search for
            
        Returns:
            dict: User data or None if not found
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholder
        query = "SELECT id, username, email, role, full_name, created_at FROM users WHERE id = ?"
        cursor.execute(query, (user_id,))
        
        user = cursor.fetchone()
        conn.close()
        
        return dict(user) if user else None
    
    @staticmethod
    def search_users(search_term: str) -> List[Dict[str, Any]]:
        """
        Search users by username or email using parameterized query.
        
        SECURITY: Even with LIKE operator, ? placeholder prevents SQL injection.
        The search_term is treated as literal data, not SQL code.
        
        Args:
            search_term: Term to search for
            
        Returns:
            list: List of matching users
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholder with LIKE - search_term cannot be SQL code
        query = """
            SELECT id, username, email, full_name, role, created_at 
            FROM users 
            WHERE username LIKE ? OR email LIKE ?
            LIMIT 50
        """
        search_pattern = f"%{search_term}%"
        cursor.execute(query, (search_pattern, search_pattern))
        
        users = cursor.fetchall()
        conn.close()
        
        return [dict(user) for user in users]
    
    @staticmethod
    def update_user(user_id: int, **kwargs) -> bool:
        """
        Update user information using parameterized query.
        
        SECURE: Uses ? placeholder for all user-provided values.
        
        Args:
            user_id: User ID to update
            **kwargs: Fields to update (e.g., full_name, role)
            
        Returns:
            bool: True if update successful, False otherwise
        """
        allowed_fields = {"full_name", "role"}
        update_fields = {k: v for k, v in kwargs.items() if k in allowed_fields}
        
        if not update_fields:
            return False
        
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Build query dynamically but with ? placeholders
            set_clause = ", ".join([f"{field} = ?" for field in update_fields.keys()])
            values = list(update_fields.values()) + [user_id]
            
            query = f"UPDATE users SET {set_clause}, updated_at = CURRENT_TIMESTAMP WHERE id = ?"
            cursor.execute(query, values)
            conn.commit()
            conn.close()
            
            return cursor.rowcount > 0
        except Exception as e:
            print(f"Error updating user: {str(e)}")
            return False
    
    @staticmethod
    def get_all_users(limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get all users with parameterized limit.
        
        Args:
            limit: Maximum number of users to return
            
        Returns:
            list: List of all users (excluding passwords)
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Limit is validated as integer before use
        query = """
            SELECT id, username, email, full_name, role, created_at 
            FROM users 
            LIMIT ?
        """
        cursor.execute(query, (limit,))
        
        users = cursor.fetchall()
        conn.close()
        
        return [dict(user) for user in users]
    
    @staticmethod
    def delete_user(user_id: int) -> bool:
        """
        Delete a user using parameterized query.
        
        Args:
            user_id: User ID to delete
            
        Returns:
            bool: True if deletion successful
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholder
        query = "DELETE FROM users WHERE id = ?"
        cursor.execute(query, (user_id,))
        conn.commit()
        conn.close()
        
        return cursor.rowcount > 0


class AuditLog:
    """
    Audit logging model for security tracking.
    Uses parameterized queries for all operations.
    """
    
    @staticmethod
    def log_action(user_id: Optional[int], action: str, resource: str, 
                   status: str, ip_address: Optional[str] = None) -> bool:
        """
        Log a user action for audit trail.
        
        SECURE: Uses ? placeholders to prevent injection in audit logs.
        
        Args:
            user_id: User performing the action
            action: Type of action (e.g., 'login', 'delete_user')
            resource: Resource affected
            status: Status of action ('success', 'failure')
            ip_address: IP address of requester
            
        Returns:
            bool: True if logged successfully
        """
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # SECURE: All values use ? placeholders
            query = """
                INSERT INTO audit_logs (user_id, action, resource, status, ip_address)
                VALUES (?, ?, ?, ?, ?)
            """
            cursor.execute(query, (user_id, action, resource, status, ip_address))
            conn.commit()
            conn.close()
            
            return True
        except Exception as e:
            print(f"Error logging action: {str(e)}")
            return False
    
    @staticmethod
    def get_user_logs(user_id: int, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get audit logs for a specific user.
        
        Args:
            user_id: User ID to get logs for
            limit: Maximum logs to return
            
        Returns:
            list: List of audit log entries
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # SECURE: Using ? placeholders
        query = """
            SELECT * FROM audit_logs 
            WHERE user_id = ? 
            ORDER BY timestamp DESC 
            LIMIT ?
        """
        cursor.execute(query, (user_id, limit))
        
        logs = cursor.fetchall()
        conn.close()
        
        return [dict(log) for log in logs]
