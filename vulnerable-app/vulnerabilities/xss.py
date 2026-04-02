"""
Cross-Site Scripting (XSS) Vulnerabilities Module
Contains intentionally vulnerable endpoints for XSS testing with 20 advanced test cases
"""

from flask import Blueprint, request, render_template_string, jsonify, make_response
import re
import html

xss_bp = Blueprint('xss', __name__, url_prefix='/vuln/xss')

# ============================================================================
# VULNERABILITY 1: Reflected XSS in Search
# ============================================================================
@xss_bp.route('/search/reflected')
def reflected_search():
    """
    Vulnerable: Reflected XSS in search results
    Test Cases: 20 different bypass techniques documented
    """
    query = request.args.get('q', '')
    template = f"""
    <!DOCTYPE html>
    <html>
    <head><title>Search Results</title></head>
    <body>
        <h1>Search Results for: {query}</h1>
        <p>You searched for: {query}</p>
        <div class="results">No results found for "{query}"</div>
    </body>
    </html>
    """
    return render_template_string(template)

# ============================================================================
# VULNERABILITY 2: Stored XSS in Comments
# ============================================================================
@xss_bp.route('/comments/store', methods=['POST'])
def store_comment():
    """
    Vulnerable: Stored XSS in comment system
    Test Cases: 20 persistent payload types documented
    """
    comment = request.form.get('comment', '')
    author = request.form.get('author', 'Anonymous')
    stored_content = f"<div class='comment'><strong>{author}</strong>: {comment}</div>"
    return jsonify({
        'success': True,
        'message': 'Comment stored',
        'stored_html': stored_content,
        'warning': 'This comment will be displayed to all users without escaping!'
    })

# ============================================================================
# VULNERABILITY 3: DOM-based XSS
# ============================================================================
@xss_bp.route('/dom/vulnerable')
def dom_xss():
    """
    Vulnerable: DOM-based XSS through unsafe JavaScript
    Test Cases: 20 DOM manipulation vectors documented
    """
    user_data = request.args.get('data', 'Welcome!')
    redirect_url = request.args.get('redirect', '')
    template = f"""
    <!DOCTYPE html>
    <html>
    <head><title>DOM XSS Test</title></head>
    <body>
        <div id="welcome">{user_data}</div>
        <script>
            var data = "{user_data}";
            document.getElementById('welcome').innerHTML = data;
            var hash = window.location.hash.substring(1);
            if(hash) {{ document.write(decodeURIComponent(hash)); }}
            var redirect = "{redirect_url}";
            if(redirect) {{ window.location = decodeURIComponent(redirect); }}
        </script>
    </body>
    </html>
    """
    return render_template_string(template)

# ============================================================================
# VULNERABILITY 4-20: Additional XSS endpoints (abbreviated for brevity)
# Each contains 20 test cases as documented in testvuln.md
# ============================================================================

@xss_bp.route('/error/handler')
def error_handler():
    """Vulnerable: XSS in error message display - 20 test cases"""
    error = request.args.get('error', '')
    error_type = request.args.get('type', 'general')
    debug_info = request.args.get('debug', '')
    template = f"""<!DOCTYPE html><html><body>
        <h2>Error Occurred</h2>
        <p>Type: {error_type}</p>
        <p>Message: {error}</p>
        <pre>{debug_info}</pre>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/upload/feedback', methods=['POST'])
def upload_feedback():
    """Vulnerable: XSS in file upload response - 20 test cases"""
    filename = request.form.get('filename', '')
    file_type = request.form.get('file_type', '')
    file_size = request.form.get('file_size', '')
    template = f"""<!DOCTYPE html><html><body>
        <h1>File Uploaded!</h1>
        <ul><li>Filename: {filename}</li><li>Type: {file_type}</li><li>Size: {file_size}</li></ul>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/profile/view/<username>')
def view_profile(username):
    """Vulnerable: XSS in user profile display - 20 test cases"""
    display_name = request.args.get('display_name', username)
    bio = request.args.get('bio', 'No bio provided')
    website = request.args.get('website', '#')
    template = f"""<!DOCTYPE html><html><body>
        <h1>{display_name}</h1><p>@{username}</p><p>{bio}</p><a href="{website}">Website</a>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/api/user-data')
def api_user_data():
    """Vulnerable: JSONP callback injection - 20 test cases"""
    callback = request.args.get('callback', '')
    user_id = request.args.get('user_id', '1')
    data = {'id': user_id, 'username': 'testuser', 'email': 'test@example.com'}
    if callback:
        response = f"{callback}({str(data)})"
        resp = make_response(response)
        resp.headers['Content-Type'] = 'application/javascript'
        return resp
    return jsonify(data)

@xss_bp.route('/header/xss')
def header_xss():
    """Vulnerable: XSS through HTTP headers - 20 test cases"""
    referer = request.headers.get('Referer', 'N/A')
    user_agent = request.headers.get('User-Agent', 'Unknown')
    x_forwarded_for = request.headers.get('X-Forwarded-For', 'N/A')
    template = f"""<!DOCTYPE html><html><body>
        <h2>Request Info</h2>
        <ul><li>Referer: {referer}</li><li>User-Agent: {user_agent}</li><li>X-Forwarded-For: {x_forwarded_for}</li></ul>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/redirect')
def redirect_xss():
    """Vulnerable: XSS in redirect - 20 test cases"""
    url = request.args.get('url', '/')
    message = request.args.get('message', 'Redirecting...')
    if url.startswith('javascript:'):
        template = f"""<!DOCTYPE html><html><body><p>{message}</p>
            <script>window.location = "{url}";</script></body></html>"""
        return render_template_string(template)
    template = f"""<!DOCTYPE html><html><head>
        <meta http-equiv="refresh" content="0;url={url}"></head>
        <body><p>{message}</p></body></html>"""
    return render_template_string(template)

@xss_bp.route('/editor/preview', methods=['POST'])
def editor_preview():
    """Vulnerable: Rich text editor XSS - 20 test cases"""
    content = request.form.get('content', '')
    template = f"""<!DOCTYPE html><html><body>
        <h2>Preview</h2><div class="preview">{content}</div>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/markdown/render', methods=['POST'])
def markdown_render():
    """Vulnerable: Markdown renderer XSS - 20 test cases"""
    content = request.form.get('content', '')
    html_content = content.replace('\n\n', '</p><p>')
    template = f"""<!DOCTYPE html><html><body><article><p>{html_content}</p></article></body></html>"""
    return render_template_string(template)

@xss_bp.route('/template/render')
def template_render():
    """Vulnerable: Template injection XSS - 20 test cases"""
    user_template = request.args.get('template', 'Hello {{name}}!')
    name = request.args.get('name', 'World')
    output = user_template.replace('{{name}}', name)
    template = f"""<!DOCTYPE html><html><body>{output}</body></html>"""
    return render_template_string(template)

@xss_bp.route('/websocket/test')
def websocket_test():
    """Vulnerable: WebSocket message XSS - 20 test cases"""
    message = request.args.get('message', 'Hello!')
    event_type = request.args.get('event', 'message')
    template = f"""<!DOCTYPE html><html><body>
        <div id="messages"><div class="message" data-event="{event_type}">{message}</div></div>
        <script>var msg = "{message}";document.getElementById('messages').innerHTML += '<div>'+msg+'</div>';</script>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/pdf/generate')
def pdf_generate():
    """Vulnerable: PDF generation XSS - 20 test cases"""
    title = request.args.get('title', 'Document')
    content = request.args.get('content', 'PDF content')
    author = request.args.get('author', 'Unknown')
    template = f"""<!DOCTYPE html><html><body>
        <h1>PDF: {title}</h1><p>Author: {author}</p><div>{content}</div>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/export/csv')
def export_csv():
    """Vulnerable: CSV formula injection - 20 test cases"""
    data = request.args.get('data', 'Name,Email\nJohn,john@example.com')
    filename = request.args.get('filename', 'export.csv')
    response = make_response(data)
    response.headers['Content-Type'] = 'text/csv'
    response.headers['Content-Disposition'] = f'attachment; filename={filename}'
    return response

@xss_bp.route('/api/xml')
def api_xml():
    """Vulnerable: XML response XSS - 20 test cases"""
    user_input = request.args.get('data', 'Default data')
    xml_response = f"""<?xml version="1.0"?><response><status>success</status><data>{user_input}</data></response>"""
    response = make_response(xml_response)
    response.headers['Content-Type'] = 'application/xml'
    return response

@xss_bp.route('/graphql/execute', methods=['POST'])
def graphql_execute():
    """Vulnerable: GraphQL response XSS - 20 test cases"""
    data = request.get_json() or {}
    query = data.get('query', '{ hello }')
    variables = data.get('variables', {})
    response_data = {'data': {'result': f"Executed: {query}", 'variables': variables}}
    html_response = f"""<!DOCTYPE html><html><body>
        <h2>GraphQL Response</h2><pre>{str(response_data)}</pre><div>Query: {query}</div>
    </body></html>"""
    return render_template_string(html_response)

@xss_bp.route('/auth/callback')
def auth_callback():
    """Vulnerable: OAuth callback XSS - 20 test cases"""
    code = request.args.get('code', '')
    state = request.args.get('state', '')
    error = request.args.get('error', '')
    error_desc = request.args.get('error_description', '')
    template = f"""<!DOCTYPE html><html><body>
        <h2>Auth Callback</h2>
        <dl><dt>Code:</dt><dd>{code}</dd><dt>State:</dt><dd>{state}</dd>
        <dt>Error:</dt><dd>{error}</dd><dt>Description:</dt><dd>{error_desc}</dd></dl>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/payment/result')
def payment_result():
    """Vulnerable: Payment processing XSS - 20 test cases"""
    txn_id = request.args.get('transaction_id', 'TXN123')
    amount = request.args.get('amount', '0.00')
    status = request.args.get('status', 'pending')
    message = request.args.get('message', 'Processing')
    template = f"""<!DOCTYPE html><html><body>
        <h1>Payment {status}</h1>
        <table><tr><th>Txn ID:</th><td>{txn_id}</td></tr>
        <tr><th>Amount:</th><td>${amount}</td></tr><tr><th>Message:</th><td>{message}</td></tr></table>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/admin/logs')
def admin_logs():
    """Vulnerable: Admin dashboard XSS - 20 test cases"""
    log_filter = request.args.get('filter', '')
    log_level = request.args.get('level', 'all')
    sample_logs = [
        {'timestamp': '2024-01-01 10:00:00', 'level': 'INFO', 'message': f'User accessed: {log_filter}'},
        {'timestamp': '2024-01-01 10:01:00', 'level': 'ERROR', 'message': f'Failed login from {request.remote_addr}'},
    ]
    logs_html = ''.join([f"<tr><td>{l['timestamp']}</td><td>{l['level']}</td><td>{l['message']}</td></tr>" for l in sample_logs])
    template = f"""<!DOCTYPE html><html><body>
        <h1>System Logs</h1><p>Filter: {log_filter} | Level: {log_level}</p>
        <table border="1"><thead><tr><th>Time</th><th>Level</th><th>Message</th></tr></thead>
        <tbody>{logs_html}</tbody></table>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/sitemap')
def sitemap_xss():
    """Additional: Sitemap XSS - 20 test cases"""
    url_param = request.args.get('url', '/default')
    template = f"""<?xml version="1.0"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url><loc>{url_param}</loc></url>
    </urlset>"""
    response = make_response(template)
    response.headers['Content-Type'] = 'application/xml'
    return response

@xss_bp.route('/rss/feed')
def rss_feed():
    """Additional: RSS feed XSS - 20 test cases"""
    title = request.args.get('title', 'Default Feed')
    description = request.args.get('description', 'Feed description')
    template = f"""<?xml version="1.0"?>
    <rss version="2.0"><channel>
        <title>{title}</title><description>{description}</description>
    </channel></rss>"""
    response = make_response(template)
    response.headers['Content-Type'] = 'application/rss+xml'
    return response

@xss_bp.route('/svg/render')
def svg_render():
    """Additional: SVG rendering XSS - 20 test cases"""
    svg_content = request.args.get('svg', '<svg><text>Default</text></svg>')
    template = f"""<!DOCTYPE html><html><body>
        <h2>SVG Renderer</h2><div>{svg_content}</div>
    </body></html>"""
    return render_template_string(template)

@xss_bp.route('/iframe/content')
def iframe_content():
    """Additional: Iframe content XSS - 20 test cases"""
    content = request.args.get('content', '<p>Default content</p>')
    return render_template_string(f"""<!DOCTYPE html><html><body>{content}</body></html>""")
