"""
SQL Injection Vulnerabilities Module
Contains intentionally vulnerable endpoints for SQLi testing with 20 advanced test cases
"""

from flask import Blueprint, request, render_template, jsonify, g
from models import db, User, Post, Comment, Product, Order, AuditLog
from datetime import datetime
import sqlite3

sqli_bp = Blueprint('sqli', __name__, url_prefix='/vuln/sqli')

def get_db_connection():
    """Get direct database connection - intentionally unsafe"""
    conn = sqlite3.connect('instance/vulnerable_app.db')
    conn.row_factory = sqlite3.Row
    return conn

# ============================================================================
# VULNERABILITY 1: Classic UNION-based SQLi in Search
# ============================================================================
@sqli_bp.route('/search/users')
def search_users():
    """
    Vulnerable: UNION-based SQL injection in user search
    Test Cases:
    1. Basic UNION SELECT to extract all users
    2. UNION SELECT to extract password hashes
    3. UNION SELECT with NULL padding
    4. Extract table names from sqlite_master
    5. Extract column names using pragma
    6. ORDER BY clause to determine column count
    7. UNION SELECT to extract API keys
    8. Boolean-based blind SQLi
    9. Time-based blind SQLi (using CASE)
    10. Second-order SQLi via stored search
    11. Error-based SQLi using CAST
    12. Stacked queries for INSERT
    13. Stacked queries for UPDATE
    14. OUT-OF-BAND data exfiltration simulation
    15. WAF bypass using comments/**/
    16. WAF bypass using URL encoding
    17. WAF bypass using double URL encoding
    18. WAF bypass using case variation (SeLeCt)
    19. WAF bypass using concatenation (SEL||ECT)
    20. Polyglot payload testing
    """
    query = request.args.get('q', '')
    
    # VULNERABLE: Direct string concatenation
    sql = f"SELECT id, username, email, role FROM users WHERE username LIKE '%{query}%' OR email LIKE '%{query}%'"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        users = []
        for row in results:
            users.append({
                'id': row['id'],
                'username': row['username'],
                'email': row['email'],
                'role': row['role']
            })
        
        return render_template('vulnerabilities/sqli/search_results.html', 
                             users=users, query=query, raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 2: Boolean-based Blind SQLi in Login
# ============================================================================
@sqli_bp.route('/login/advanced', methods=['GET', 'POST'])
def advanced_login():
    """
    Vulnerable: Boolean-based blind SQL injection in login
    Test Cases:
    1. Basic authentication bypass (' OR '1'='1)
    2. Authentication bypass with comments
    3. Extract admin username character by character
    4. Extract password hash character by character
    5. Determine database name length
    6. Extract database name
    7. Determine table count
    8. Extract first table name
    9. Time-based extraction automation test
    10. Binary search optimization test
    11. Case-sensitive extraction
    12. Special character handling in extraction
    13. NULL byte injection
    14. HTTP parameter pollution
    15. Cookie-based SQLi vector
    16. Header-based SQLi (User-Agent)
    17. Header-based SQLi (Referer)
    18. JSON body SQLi
    19. XML body SQLi
    20. Multipart form SQLi
    """
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        # VULNERABLE: String concatenation in authentication
        sql = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{password}' AND is_active = 1"
        
        try:
            conn = get_db_connection()
            cursor = conn.execute(sql)
            user = cursor.fetchone()
            conn.close()
            
            if user:
                return render_template('vulnerabilities/sqli/login_success.html', 
                                     user=dict(user), raw_sql=sql)
            else:
                return render_template('vulnerabilities/sqli/login_fail.html', 
                                     raw_sql=sql, success=False)
        except Exception as e:
            return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)
    
    return render_template('vulnerabilities/sqli/advanced_login.html')

# ============================================================================
# VULNERABILITY 3: Time-based Blind SQLi in Product Filter
# ============================================================================
@sqli_bp.route('/products/filter')
def filter_products():
    """
    Vulnerable: Time-based blind SQL injection in product filtering
    Test Cases:
    1. Basic time delay detection
    2. Conditional time delays
    3. Extract data using time delays
    4. Nested CASE statements
    5. Multiple condition testing
    6. Arithmetic-based time delays
    7. String function-based delays
    8. Aggregate function delays
    9. Subquery-based delays
    10. JOIN-based delays
    11. UNION-based time extraction
    12. Error-time correlation
    13. Parallel request timing analysis
    14. Statistical timing analysis
    15. Network jitter compensation testing
    16. Batched timing attacks
    17. Asynchronous timing detection
    18. Race condition timing
    19. Resource exhaustion timing
    20. Side-channel timing variations
    """
    category = request.args.get('category', '')
    min_price = request.args.get('min_price', '0')
    max_price = request.args.get('max_price', '9999')
    sort = request.args.get('sort', 'name')
    
    # VULNERABLE: Multiple injection points
    sql = f"""SELECT * FROM products 
              WHERE category = '{category}' 
              AND price >= {min_price} 
              AND price <= {max_price}
              ORDER BY {sort}"""
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        products = cursor.fetchall()
        conn.close()
        
        product_list = []
        for row in products:
            product_list.append({
                'id': row['id'],
                'name': row['name'],
                'price': row['price'],
                'category': row['category'],
                'description': row['description']
            })
        
        return render_template('vulnerabilities/sqli/products.html', 
                             products=product_list, raw_sql=sql,
                             params={'category': category, 'min_price': min_price, 
                                    'max_price': max_price, 'sort': sort})
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 4: Error-based SQLi in Order Lookup
# ============================================================================
@sqli_bp.route('/order/lookup')
def lookup_order():
    """
    Vulnerable: Error-based SQL injection revealing database structure
    Test Cases:
    1. Basic error generation
    2. Extract database version
    3. Extract current user
    4. List all tables via error messages
    5. List columns of specific table
    6. Data type enumeration
    7. Constraint enumeration
    8. Index enumeration
    9. Trigger enumeration
    10. View enumeration
    11. Function enumeration
    12. Stored procedure enumeration
    13. Permission enumeration
    14. Linked server enumeration
    15. Cluster information leakage
    16. Backup history leakage
    17. Job history leakage
    18. Session information leakage
    19. Transaction log leakage
    20. Extended stored procedure enumeration
    """
    order_id = request.args.get('order_id', '')
    email = request.args.get('email', '')
    
    # VULNERABLE: Multiple error-prone queries
    sql = f"SELECT o.*, u.username, u.email FROM orders o JOIN users u ON o.user_id = u.id WHERE o.id = '{order_id}' AND u.email = '{email}'"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        order = cursor.fetchone()
        conn.close()
        
        if order:
            return render_template('vulnerabilities/sqli/order_found.html', 
                                 order=dict(order), raw_sql=sql)
        else:
            return render_template('vulnerabilities/sqli/order_not_found.html', 
                                 raw_sql=sql)
    except Exception as e:
        # Intentionally expose full error with SQL
        return render_template('vulnerabilities/sqli/error.html', 
                             error=str(e), sql=sql, error_type=type(e).__name__)

# ============================================================================
# VULNERABILITY 5: Stacked Queries in Comment Creation
# ============================================================================
@sqli_bp.route('/comment/create', methods=['POST'])
def create_comment():
    """
    Vulnerable: Stacked queries allowing multiple SQL statements
    Test Cases:
    1. Basic stacked INSERT
    2. Stacked UPDATE to modify data
    3. Stacked DELETE to remove data
    4. Stacked CREATE TABLE
    5. Stacked DROP TABLE (simulated)
    6. Stacked GRANT privileges
    7. Stacked EXECUTE commands
    8. Multiple stacked statements
    9. Conditional stacked queries
    10. Loop-based stacked queries
    11. Cursor-based data extraction
    12. Temp table creation and query
    13. Variable declaration and use
    14. Dynamic SQL execution
    15. Stored procedure creation
    16. Trigger creation
    17. View creation
    18. Function creation
    19. Schema modification
    20. Database link creation
    """
    post_id = request.form.get('post_id', '')
    content = request.form.get('content', '')
    author_id = request.form.get('author_id', '')
    
    # VULNERABLE: Allows multiple statements
    sql = f"""INSERT INTO comments (post_id, user_id, content, created_at, is_approved) 
              VALUES ({post_id}, {author_id}, '{content}', datetime('now'), 0); 
              -- Additional statements can be appended"""
    
    try:
        conn = get_db_connection()
        conn.executescript(sql)  # VULNERABLE: executescript allows multiple statements
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Comment submitted for approval', 'sql': sql})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'sql': sql}), 500

# ============================================================================
# VULNERABILITY 6: Second-Order SQLi in Profile Update
# ============================================================================
@sqli_bp.route('/profile/update', methods=['POST'])
def update_profile():
    """
    Vulnerable: Second-order SQL injection - payload stored then executed
    Test Cases:
    1. Store payload in username
    2. Store payload in email
    3. Store payload in bio
    4. Trigger via profile view
    5. Trigger via search
    6. Trigger via export
    7. Trigger via notification
    8. Trigger via report generation
    9. Trigger via email sending
    10. Trigger via webhook
    11. Delayed execution testing
    12. Cross-user payload triggering
    13. Admin-triggered payload
    14. Automated task triggering
    15. Batch processing triggering
    16. Cache invalidation triggering
    17. Sync operation triggering
    18. Import operation triggering
    19. Export operation triggering
    20. Cleanup job triggering
    """
    if not hasattr(g, 'user') or not g.user:
        return jsonify({'success': False, 'error': 'Not authenticated'}), 401
    
    username = request.form.get('username', '')
    email = request.form.get('email', '')
    bio = request.form.get('bio', '')
    
    # VULNERABLE: Store potentially malicious data
    user = User.query.get(g.user.id)
    user.username = username  # Payload stored here
    user.email = email        # Or here
    user.bio = bio            # Or here
    
    db.session.commit()
    
    # Later, this data might be used unsafely in another query
    audit_sql = f"INSERT INTO audit_logs (user_id, action, details) VALUES ({user.id}, 'profile_update', '{username}')"
    
    return jsonify({'success': True, 'message': 'Profile updated', 'audit_sql': audit_sql})

# ============================================================================
# VULNERABILITY 7: INSERT/UPDATE SQLi in Registration
# ============================================================================
@sqli_bp.route('/register/advanced', methods=['POST'])
def advanced_register():
    """
    Vulnerable: SQL injection in INSERT statement during registration
    Test Cases:
    1. Basic INSERT bypass
    2. Extract data via INSERT...SELECT
    3. Duplicate entry error-based extraction
    4. UPDATE injection via duplicate key
    5. Privilege escalation via role field
    6. Multiple value insertion
    7. DEFAULT keyword abuse
    8. NULL injection
    9. Type confusion in INSERT
    10. Column count mismatch exploitation
    11. Subquery in VALUES
    12. Function call in VALUES
    13. CASE statement in VALUES
    14. UNION in SELECT portion
    15. JOIN in SELECT portion
    16. GROUP BY in SELECT portion
    17. HAVING in SELECT portion
    18. WINDOW functions exploitation
    19. CTE (Common Table Expression) abuse
    20. Recursive CTE for enumeration
    """
    username = request.form.get('username', '')
    email = request.form.get('email', '')
    password = request.form.get('password', '')
    role = request.form.get('role', 'user')  # User-controllable!
    
    # VULNERABLE: Direct interpolation in INSERT
    sql = f"INSERT INTO users (username, email, password_hash, role, created_at) VALUES ('{username}', '{email}', '{password}', '{role}', datetime('now'))"
    
    try:
        conn = get_db_connection()
        conn.execute(sql)
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Registration successful', 'sql': sql})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'sql': sql}), 500

# ============================================================================
# VULNERABILITY 8: ORDER BY SQLi in Sorting
# ============================================================================
@sqli_bp.route('/posts/sorted')
def sorted_posts():
    """
    Vulnerable: SQL injection in ORDER BY clause
    Test Cases:
    1. Basic ORDER BY injection
    2. ASC/DESC manipulation
    3. Multiple column sorting injection
    4. CASE-based ordering for extraction
    5. IF-based ordering
    6. UNION in ORDER BY (SQLite specific)
    7. Subquery in ORDER BY
    8. Function call in ORDER BY
    9. COLLATE injection
    10. NULLS FIRST/LAST manipulation
    11. Random seed manipulation
    12. Custom sort order injection
    13. Numeric column reference abuse
    14. Expression-based ordering
    15. Aggregate in ORDER BY
    16. Window function in ORDER BY
    17. JSON extraction in ORDER BY
    18. Full-text search score manipulation
    19. Geospatial ordering injection
    20. Multi-byte character sorting exploitation
    """
    sort_by = request.args.get('sort', 'created_at')
    order = request.args.get('order', 'DESC')
    
    # VULNERABLE: No validation on sort parameters
    sql = f"SELECT * FROM posts WHERE is_published = 1 ORDER BY {sort_by} {order}"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        posts = cursor.fetchall()
        conn.close()
        
        post_list = []
        for row in posts:
            post_list.append({
                'id': row['id'],
                'title': row['title'],
                'content': row['content'],
                'created_at': row['created_at'],
                'view_count': row['view_count']
            })
        
        return render_template('vulnerabilities/sqli/sorted_posts.html', 
                             posts=post_list, raw_sql=sql,
                             sort_by=sort_by, order=order)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 9: LIKE Clause SQLi in Search
# ============================================================================
@sqli_bp.route('/search/posts')
def search_posts():
    """
    Vulnerable: SQL injection in LIKE clause
    Test Cases:
    1. Escape single quote in LIKE
    2. Wildcard manipulation (% and _)
    3. OR-based extraction
    4. AND-based blind injection
    5. Character-by-character extraction
    6. Length-based extraction
    7. ESCAPE clause injection
    8. Multiple LIKE conditions
    9. NOT LIKE exploitation
    10. Case sensitivity manipulation
    11. Unicode normalization attacks
    12. Collation-based bypass
    13. Full-text search injection
    14. Regular expression injection (if supported)
    15. Soundex/Metaphone injection
    16. Levenshtein distance exploitation
    17. Trigram similarity attacks
    18. Vector search injection
    19. Fuzzy match exploitation
    20. Phonetic matching abuse
    """
    title_search = request.args.get('title', '')
    content_search = request.args.get('content', '')
    
    # VULNERABLE: Improper escaping in LIKE
    sql = f"""SELECT * FROM posts 
              WHERE title LIKE '%{title_search}%' 
              AND content LIKE '%{content_search}%'
              AND is_published = 1"""
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        posts = cursor.fetchall()
        conn.close()
        
        post_list = []
        for row in posts:
            post_list.append({
                'id': row['id'],
                'title': row['title'],
                'content': row['content'][:200],  # Truncate for display
                'created_at': row['created_at']
            })
        
        return render_template('vulnerabilities/sqli/search_posts.html', 
                             posts=post_list, raw_sql=sql,
                             title_search=title_search, content_search=content_search)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 10: HAVING/GROUP BY SQLi in Analytics
# ============================================================================
@sqli_bp.route('/analytics/summary')
def analytics_summary():
    """
    Vulnerable: SQL injection in GROUP BY and HAVING clauses
    Test Cases:
    1. Basic GROUP BY injection
    2. HAVING clause injection
    3. Aggregate function manipulation
    4. Multiple grouping columns
    5. ROLLUP/CUBE injection
    6. GROUPING SETS exploitation
    7. FILTER clause injection
    8. Window frame specification
    9. PARTITION BY injection
    10. RANGE/ROWS frame manipulation
    11. LAG/LEAD function exploitation
    12. FIRST_VALUE/LAST_VALUE abuse
    13. NTH_VALUE exploitation
    14. NTILE manipulation
    15. PERCENT_RANK/RANK injection
    16. CUME_DIST exploitation
    17. DENSE_RANK manipulation
    18. ROW_NUMBER exploitation
    19. Complex analytic function chains
    20. Nested window functions
    """
    group_by = request.args.get('group_by', 'category')
    having_condition = request.args.get('having', '1=1')
    
    # VULNERABLE: User controls GROUP BY and HAVING
    sql = f"""SELECT category, COUNT(*) as count, SUM(price) as total
              FROM products 
              GROUP BY {group_by}
              HAVING {having_condition}"""
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        analytics = []
        for row in results:
            analytics.append({
                'category': row[0],
                'count': row[1],
                'total': row[2]
            })
        
        return render_template('vulnerabilities/sqli/analytics.html', 
                             analytics=analytics, raw_sql=sql,
                             group_by=group_by, having=having_condition)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 11: IN Clause SQLi in Bulk Operations
# ============================================================================
@sqli_bp.route('/bulk/delete', methods=['POST'])
def bulk_delete():
    """
    Vulnerable: SQL injection in IN clause
    Test Cases:
    1. Basic IN clause escape
    2. Subquery in IN clause
    3. UNION in IN clause
    4. Multiple value injection
    5. Negation exploitation (NOT IN)
    6. ANY/SOME/ALL operator injection
    7. EXISTS/NOT EXISTS conversion
    8. Tuple comparison injection
    9. Row value constructor abuse
    10. Array literal injection
    11. JSON array exploitation
    12. CSV parsing vulnerabilities
    13. Whitespace splitting attacks
    14. Null byte termination
    15. Comment-based splitting
    16. Operator precedence exploitation
    17. Type coercion in IN
    18. Implicit conversion attacks
    19. Collation-based bypass
    20. Encoding-based splitting
    """
    ids = request.form.get('ids', '')  # Comma-separated list like "1,2,3"
    
    # VULNERABLE: Direct interpolation of ID list
    sql = f"DELETE FROM posts WHERE id IN ({ids})"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        deleted_count = cursor.rowcount
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'deleted': deleted_count, 'sql': sql})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'sql': sql}), 500

# ============================================================================
# VULNERABILITY 12: LIMIT/OFFSET SQLi in Pagination
# ============================================================================
@sqli_bp.route('/items/paginated')
def paginated_items():
    """
    Vulnerable: SQL injection in LIMIT and OFFSET clauses
    Test Cases:
    1. Basic LIMIT injection
    2. OFFSET injection
    3. Negative OFFSET exploitation
    4. Large LIMIT DoS
    5. UNION in LIMIT (SQLite specific)
    6. Subquery in LIMIT
    7. Expression in LIMIT
    8. FETCH FIRST injection
    9. NEXT/FOR KEYSET injection
    10. Cursor-based pagination abuse
    11. Token-based pagination injection
    12. Time-based pagination attacks
    13. Memory exhaustion via large pages
    14. CPU exhaustion via complex ordering
    15. Disk exhaustion via temp tables
    16. Network exhaustion via large responses
    17. Race condition in pagination
    18. TOCTOU in pagination state
    19. Consistency issues in pagination
    20. Phantom read exploitation
    """
    limit = request.args.get('limit', '10')
    offset = request.args.get('offset', '0')
    
    # VULNERABLE: No validation on pagination parameters
    sql = f"SELECT * FROM products LIMIT {limit} OFFSET {offset}"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        items = cursor.fetchall()
        conn.close()
        
        item_list = []
        for row in items:
            item_list.append({
                'id': row['id'],
                'name': row['name'],
                'price': row['price']
            })
        
        return render_template('vulnerabilities/sqli/paginated.html', 
                             items=item_list, raw_sql=sql,
                             limit=limit, offset=offset)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 13: JOIN Condition SQLi
# ============================================================================
@sqli_bp.route('/reports/user-orders')
def user_orders_report():
    """
    Vulnerable: SQL injection in JOIN conditions
    Test Cases:
    1. Basic JOIN condition injection
    2. LEFT JOIN exploitation
    3. RIGHT JOIN exploitation
    4. FULL OUTER JOIN injection
    5. CROSS JOIN DoS
    6. SELF JOIN exploitation
    7. NATURAL JOIN injection
    8. USING clause injection
    9. Multiple JOIN chaining
    10. Subquery in JOIN
    11. LATERAL JOIN exploitation
    12. APPLY operator injection
    13. PIVOT/UNPIVOT injection
    14. MATCH_RECOGNIZE exploitation
    15. MODEL clause injection
    16. CONNECT BY exploitation (Oracle)
    17. START WITH injection
    18. Hierarchical query abuse
    19. Graph pattern injection
    20. Recursive JOIN exploitation
    """
    join_condition = request.args.get('join_on', 'o.user_id = u.id')
    extra_condition = request.args.get('extra', '1=1')
    
    # VULNERABLE: User controls JOIN condition
    sql = f"""SELECT u.username, u.email, o.id as order_id, o.total
              FROM users u
              INNER JOIN orders o ON {join_condition}
              WHERE {extra_condition}"""
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        report = []
        for row in results:
            report.append({
                'username': row[0],
                'email': row[1],
                'order_id': row[2],
                'total': row[3]
            })
        
        return render_template('vulnerabilities/sqli/report.html', 
                             data=report, raw_sql=sql,
                             join_condition=join_condition)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 14: CASE Expression SQLi
# ============================================================================
@sqli_bp.route('/data/transform')
def transform_data():
    """
    Vulnerable: SQL injection via CASE expressions
    Test Cases:
    1. Simple CASE injection
    2. Searched CASE injection
    3. Nested CASE exploitation
    4. CASE in SELECT list
    5. CASE in WHERE clause
    6. CASE in ORDER BY
    7. CASE in GROUP BY
    8. CASE in HAVING
    9. CASE in JOIN condition
   10. CASE in UPDATE SET
   11. CASE in INSERT VALUES
   12. CASE in DELETE WHERE
   13. NULLIF exploitation
   14. COALESCE injection
   15. DECODE exploitation (Oracle)
   16. IIF injection (SQL Server)
   17. CHOOSE exploitation
   18. GREATEST/LEAST injection
   19. NULL handling manipulation
   20. Type conversion via CASE
    """
    transform_type = request.args.get('type', 'uppercase')
    condition = request.args.get('condition', '1=1')
    
    # VULNERABLE: Building CASE expression from user input
    case_expr = f"""CASE 
        WHEN {condition} THEN UPPER(name)
        ELSE LOWER(name)
    END as transformed_name"""
    
    sql = f"SELECT id, {case_expr}, price FROM products"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        data = []
        for row in results:
            data.append({
                'id': row[0],
                'transformed_name': row[1],
                'price': row[2]
            })
        
        return render_template('vulnerabilities/sqli/transform.html', 
                             data=data, raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 15: Subquery SQLi
# ============================================================================
@sqli_bp.route('/compare/prices')
def compare_prices():
    """
    Vulnerable: SQL injection in subqueries
    Test Cases:
    1. Scalar subquery injection
    2. Row subquery exploitation
    3. Table subquery injection
    4. Correlated subquery attack
    5. EXISTS/NOT EXISTS injection
    6. IN/NOT IN subquery attack
    7. ANY/SOME/ALL exploitation
    8. Comparison operator subquery
    9. Multiple subquery chaining
   10. Nested subquery exploitation
   11. CTE injection
   12. Materialized CTE attack
   13. Recursive CTE DoS
   14. Lateral subquery injection
   15. Derived table exploitation
   16. Inline view injection
   17. Scalar subquery caching bypass
   18. Subquery mutation testing
   19. Uncorrelated to correlated conversion
   20. Subquery flattening prevention
    """
    comparison = request.args.get('comparison', '>')
    subquery = request.args.get('subquery', 'SELECT AVG(price) FROM products')
    
    # VULNERABLE: User provides entire subquery
    sql = f"SELECT * FROM products WHERE price {comparison} ({subquery})"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        products = []
        for row in results:
            products.append({
                'id': row['id'],
                'name': row['name'],
                'price': row['price']
            })
        
        return render_template('vulnerabilities/sqli/compare.html', 
                             products=products, raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 16: Function-based SQLi
# ============================================================================
@sqli_bp.route('/functions/execute')
def execute_functions():
    """
    Vulnerable: SQL injection via function calls
    Test Cases:
    1. String function injection
    2. Numeric function exploitation
   3. Date/time function injection
   4. Conversion function exploitation
   5. Aggregate function injection
   6. Window function exploitation
   7. Mathematical function injection
   8. Bitwise function exploitation
   9. Cryptographic function injection
   10. Hash function exploitation
   11. Encoding function injection
   12. Compression function exploitation
   13. JSON function injection
   14. XML function exploitation
   15. Full-text function injection
   16. Geospatial function exploitation
   17. Statistical function injection
   18. Machine learning function exploitation
   19. External procedure injection
   20. System function exploitation
    """
    function_name = request.args.get('func', 'UPPER')
    argument = request.args.get('arg', 'test')
    
    # VULNERABLE: User controls function name and argument
    sql = f"SELECT {function_name}('{argument}') as result"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        result = cursor.fetchone()
        conn.close()
        
        return render_template('vulnerabilities/sqli/function.html', 
                             result=result[0] if result else None, 
                             raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 17: CTE (Common Table Expression) SQLi
# ============================================================================
@sqli_bp.route('/cte/query')
def cte_query():
    """
    Vulnerable: SQL injection in Common Table Expressions
    Test Cases:
    1. Basic CTE injection
    2. Multiple CTE chaining
    3. Recursive CTE DoS
    4. CTE column alias injection
   5. CTE materialization control
   6. CTE visibility scope exploitation
   7. Nested CTE injection
   8. CTE in subquery
   9. CTE in derived table
  10. CTE in view definition
  11. CTE in stored procedure
  12. CTE in trigger
  13. CTE in function
  14. CTE in MERGE statement
  15. CTE in UPDATE with FROM
  16. CTE in DELETE with USING
  17. CTE in INSERT with SELECT
  18. CTE lateral reference
  19. CTE column count mismatch
  20. CTE type inference exploitation
    """
    cte_definition = request.args.get('cte', 'temp AS (SELECT 1 as id)')
    main_query = request.args.get('query', 'SELECT * FROM temp')
    
    # VULNERABLE: User controls CTE definition and main query
    sql = f"WITH {cte_definition}) {main_query}"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        return render_template('vulnerabilities/sqli/cte.html', 
                             results=[dict(row) for row in results],
                             raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 18: JSON/JSONB SQLi
# ============================================================================
@sqli_bp.route('/json/query')
def json_query():
    """
    Vulnerable: SQL injection via JSON operations
    Test Cases:
    1. JSON path injection
    2. JSON function injection
    3. JSON operator exploitation
    4. JSON table function injection
   5. JSON_EXISTS exploitation
   6. JSON_VALUE injection
   7. JSON_QUERY exploitation
   8. JSON_TABLE injection
   9. JSON_ARRAYAGG exploitation
  10. JSON_OBJECTAGG injection
  11. JSON_MERGE exploitation
  12. JSON_SET injection
  13. JSON_INSERT exploitation
  14. JSON_REPLACE injection
  15. JSON_REMOVE exploitation
  16. JSON_CONTAINS injection
  17. JSON_SEARCH exploitation
  18. JSON_VALID injection
  19. JSON_DEPTH exploitation
  20. JSON_LENGTH injection
    """
    json_path = request.args.get('path', '$.name')
    json_value = request.args.get('value', '{"name": "test"}')
    
    # VULNERABLE: User controls JSON path and value
    sql = f"SELECT json_extract('{json_value}', '{json_path}') as result"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        result = cursor.fetchone()
        conn.close()
        
        return render_template('vulnerabilities/sqli/json.html', 
                             result=result[0] if result else None,
                             raw_sql=sql)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', error=str(e), sql=sql)

# ============================================================================
# VULNERABILITY 19: XML SQLi
# ============================================================================
@sqli_bp.route('/xml/query')
def xml_query():
    """
    Vulnerable: SQL injection via XML operations
    Test Cases:
    1. XPath injection
    2. XQuery injection
    3. XSLT injection
    4. XMLTABLE injection
    5. XMLCAST exploitation
    6. XMLCOLATTVAL injection
    7. XMLCOMMENT exploitation
    8. XMLCONCAT injection
    9. XMLFOREST exploitation
   10. XMLPARSE injection
   11. XMLPI exploitation
   12. XMLROOT injection
   13. XMLSERIALIZE exploitation
   14. XMLISVALID injection
   15. XMLNAMESPACES exploitation
   16. XMLAGG injection
   17. XMLGROUP exploitation
   18. XMLELEMENT injection
   19. XMLATTRIBUTES exploitation
   20. XXE through SQL XML
    """
    xpath = request.args.get('xpath', '//name')
    xml_data = request.args.get('xml', '<root><name>test</name></root>')
    
    # Note: SQLite has limited XML support, this simulates the vulnerability
    # In real databases (PostgreSQL, Oracle, SQL Server), this would be exploitable
    sql = f"SELECT '{xml_data}' as xml_data, '{xpath}' as xpath"
    
    return render_template('vulnerabilities/sqli/xml.html', 
                         xml_data=xml_data, xpath=xpath, raw_sql=sql)

# ============================================================================
# VULNERABILITY 20: Polyglot/Payload Testing Endpoint
# ============================================================================
@sqli_bp.route('/polyglot/test')
def polyglot_test():
    """
    Vulnerable: Endpoint designed for testing SQLi polyglot payloads
    Test Cases:
    1. MySQL specific polyglots
    2. PostgreSQL specific polyglots
    3. SQLite specific polyglots
    4. SQL Server specific polyglots
    5. Oracle specific polyglots
    6. DB2 specific polyglots
    7. MariaDB specific polyglots
    8. Generic SQL polyglots
    9. Context-switching payloads
   10. Multi-database payloads
   11. WAF bypass polyglots
   12. IDS evasion polyglots
   13. Encoding chain polyglots
   14. Comment style polyglots
   15. Operator overloading polyglots
   16. Syntax ambiguity polyglots
   17. Parser confusion polyglots
   18. Tokenization bypass polyglots
   19. Normalization bypass polyglots
   20. Canonicalization bypass polyglots
    """
    payload = request.args.get('payload', '')
    context = request.args.get('context', 'string')
    
    # Different contexts for injection
    if context == 'string':
        sql = f"SELECT * FROM users WHERE username = '{payload}'"
    elif context == 'numeric':
        sql = f"SELECT * FROM users WHERE id = {payload}"
    elif context == 'identifier':
        sql = f"SELECT * FROM {payload}"
    elif context == 'comment':
        sql = f"SELECT * FROM users WHERE id = 1 {payload}"
    else:
        sql = f"SELECT * FROM users WHERE username = '{payload}'"
    
    try:
        conn = get_db_connection()
        cursor = conn.execute(sql)
        results = cursor.fetchall()
        conn.close()
        
        return render_template('vulnerabilities/sqli/polyglot.html', 
                             results=len(results),
                             raw_sql=sql,
                             payload=payload,
                             context=context)
    except Exception as e:
        return render_template('vulnerabilities/sqli/error.html', 
                             error=str(e), 
                             sql=sql,
                             payload=payload)
