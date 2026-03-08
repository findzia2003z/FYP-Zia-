"""
Custom SQL Injection Vulnerability Example
This is a deliberately vulnerable Flask application for testing vulnerability detection
"""

from flask import Flask, request, render_template
import sqlite3
import os

app = Flask(__name__)
DATABASE = 'users.db'


def get_db_connection():
    """Create database connection"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the database with sample data"""
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )
    ''')
    
    # Insert sample users
    conn.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
                 ('admin', 'admin@example.com', 'admin123', 'admin'))
    conn.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
                 ('john', 'john@example.com', 'password123', 'user'))
    conn.commit()
    conn.close()


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    VULNERABLE: SQL Injection vulnerability in login function
    User input is directly concatenated into SQL query
    """
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = get_db_connection()
        
        # VULNERABLE CODE: Direct string concatenation
        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        
        cursor = conn.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        if user:
            return f"Welcome {user['username']}! Role: {user['role']}"
        else:
            return "Invalid credentials"
    
    return render_template('login.html')


@app.route('/search', methods=['GET'])
def search_users():
    """
    VULNERABLE: SQL Injection in search functionality
    """
    search_term = request.args.get('q', '')
    
    conn = get_db_connection()
    
    # VULNERABLE CODE: Using string formatting
    query = "SELECT username, email FROM users WHERE username LIKE '%" + search_term + "%'"
    
    cursor = conn.execute(query)
    results = cursor.fetchall()
    conn.close()
    
    return {'users': [dict(row) for row in results]}


@app.route('/user/<user_id>')
def get_user(user_id):
    """
    VULNERABLE: SQL Injection via URL parameter
    """
    conn = get_db_connection()
    
    # VULNERABLE CODE: Direct interpolation
    sql = f"SELECT * FROM users WHERE id = {user_id}"
    
    cursor = conn.execute(sql)
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return dict(user)
    return {'error': 'User not found'}, 404


@app.route('/update_email', methods=['POST'])
def update_email():
    """
    VULNERABLE: SQL Injection in UPDATE statement
    """
    user_id = request.form.get('user_id')
    new_email = request.form.get('email')
    
    conn = get_db_connection()
    
    # VULNERABLE CODE: String concatenation in UPDATE
    update_query = "UPDATE users SET email = '" + new_email + "' WHERE id = " + user_id
    
    conn.execute(update_query)
    conn.commit()
    conn.close()
    
    return {'status': 'Email updated'}


@app.route('/delete_user', methods=['POST'])
def delete_user():
    """
    VULNERABLE: SQL Injection in DELETE statement
    """
    username = request.form.get('username')
    
    conn = get_db_connection()
    
    # VULNERABLE CODE: f-string with user input
    delete_sql = f"DELETE FROM users WHERE username = '{username}'"
    
    conn.execute(delete_sql)
    conn.commit()
    conn.close()
    
    return {'status': 'User deleted'}


@app.route('/admin/report')
def admin_report():
    """
    VULNERABLE: SQL Injection with ORDER BY clause
    """
    sort_by = request.args.get('sort', 'username')
    
    conn = get_db_connection()
    
    # VULNERABLE CODE: Direct insertion of sort parameter
    report_query = "SELECT * FROM users ORDER BY " + sort_by
    
    cursor = conn.execute(report_query)
    users = cursor.fetchall()
    conn.close()
    
    return {'users': [dict(row) for row in users]}


# Example of SAFE code (for comparison)
@app.route('/safe_login', methods=['POST'])
def safe_login():
    """
    SAFE: Using parameterized queries
    """
    username = request.form.get('username')
    password = request.form.get('password')
    
    conn = get_db_connection()
    
    # SAFE CODE: Using parameterized query
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor = conn.execute(query, (username, password))
    
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return f"Welcome {user['username']}!"
    return "Invalid credentials"


if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        init_db()
    app.run(debug=True, port=5000)
