"""
Custom XSS (Cross-Site Scripting) Vulnerability Example
This is a deliberately vulnerable Flask application for testing vulnerability detection
"""

from flask import Flask, request, render_template_string, make_response, redirect
import sqlite3

app = Flask(__name__)


@app.route('/search')
def search():
    """
    VULNERABLE: XSS via direct output of user input
    User input is directly rendered without escaping
    """
    query = request.args.get('q', '')
    
    # VULNERABLE CODE: Direct string concatenation in HTML
    html = "<html><body><h1>Search Results for: " + query + "</h1></body></html>"
    
    return html


@app.route('/profile')
def profile():
    """
    VULNERABLE: XSS via render_template_string with user input
    """
    username = request.args.get('name', 'Guest')
    
    # VULNERABLE CODE: User input in template string
    template = "<html><body><h1>Welcome " + username + "!</h1></body></html>"
    
    return render_template_string(template)


@app.route('/comment', methods=['POST'])
def comment():
    """
    VULNERABLE: Stored XSS - comments stored and displayed without sanitization
    """
    comment_text = request.form.get('comment', '')
    user_name = request.form.get('name', 'Anonymous')
    
    # VULNERABLE CODE: Direct HTML construction with user input
    response_html = "<div class='comment'><strong>" + user_name + "</strong>: " + comment_text + "</div>"
    
    return response_html


@app.route('/redirect')
def redirect_page():
    """
    VULNERABLE: XSS via JavaScript redirect with user input
    """
    url = request.args.get('url', '/')
    
    # VULNERABLE CODE: User input in JavaScript
    script = "<script>window.location='" + url + "';</script>"
    
    return script


@app.route('/message')
def message():
    """
    VULNERABLE: XSS in error message
    """
    error = request.args.get('error', '')
    
    # VULNERABLE CODE: Error message with user input
    html = "<html><body><div class='error'>Error: " + error + "</div></body></html>"
    
    return html


@app.route('/dashboard')
def dashboard():
    """
    VULNERABLE: XSS via format string
    """
    user_id = request.args.get('id', '0')
    
    # VULNERABLE CODE: Format string with user input
    html = "<html><body><h1>Dashboard for user {}</h1></body></html>".format(user_id)
    
    return html


@app.route('/greet')
def greet():
    """
    VULNERABLE: XSS via f-string
    """
    name = request.args.get('name', 'User')
    
    # VULNERABLE CODE: f-string with user input
    html = f"<html><body><h1>Hello {name}!</h1></body></html>"
    
    return html


@app.route('/notification')
def notification():
    """
    VULNERABLE: XSS in notification banner
    """
    msg = request.args.get('msg', '')
    
    # VULNERABLE CODE: Direct concatenation in HTML attribute
    html = "<div id='banner' data-message='" + msg + "'>Notification</div>"
    
    return html


@app.route('/preview')
def preview():
    """
    VULNERABLE: XSS in content preview
    """
    content = request.args.get('content', '')
    
    # VULNERABLE CODE: innerHTML-style injection
    html = "<div id='preview'>" + content + "</div>"
    
    return html


@app.route('/title')
def title():
    """
    VULNERABLE: XSS in page title
    """
    page_title = request.args.get('title', 'Home')
    
    # VULNERABLE CODE: User input in title tag
    html = "<html><head><title>" + page_title + "</title></head><body>Page</body></html>"
    
    return html


# Example of SAFE code (for comparison)
@app.route('/safe_search')
def safe_search():
    """
    SAFE: Using proper escaping
    """
    from markupsafe import escape
    query = request.args.get('q', '')
    
    # SAFE CODE: Using escape function
    html = f"<html><body><h1>Search Results for: {escape(query)}</h1></body></html>"
    
    return html


@app.route('/safe_profile')
def safe_profile():
    """
    SAFE: Using Jinja2 template with auto-escaping
    """
    username = request.args.get('name', 'Guest')
    
    # SAFE CODE: Jinja2 auto-escapes by default
    return render_template_string(
        "<html><body><h1>Welcome {{ username }}!</h1></body></html>",
        username=username
    )


if __name__ == '__main__':
    app.run(debug=True, port=5000)
