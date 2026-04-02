"""
NoSQL Injection Vulnerabilities Module
Contains intentionally vulnerable endpoints for NoSQLi testing with 20 advanced test cases
Uses MongoDB-style queries (simulated for SQLite compatibility)
"""

from flask import Blueprint, request, render_template, jsonify, g
from models import db, User, Post, Comment, Product, Order, AuditLog
import json
import re

nosqli_bp = Blueprint('nosqli', __name__, url_prefix='/vuln/nosqli')

# ============================================================================
# VULNERABILITY 1: Query Operator Injection in Search
# ============================================================================
@nosqli_bp.route('/search/advanced')
def advanced_search():
    """
    Vulnerable: NoSQL operator injection in search queries
    Test Cases:
    1. Basic $ne operator to bypass authentication
    2. $gt/$lt operators for range queries
    3. $in operator for array injection
    4. $nin operator for negation attacks
    5. $or operator for logical bypass
    6. $and operator for complex conditions
    7. $nor operator for negated disjunction
    8. $exists operator for field detection
    9. $type operator for type-based attacks
   10. $mod operator for modulo attacks
   11. $regex operator for pattern matching
   12. $text operator for full-text injection
   13. $where operator for JavaScript injection
   14. $expr operator for expression injection
   15. $jsonSchema operator for schema attacks
   16. Nested operator injection
   17. Array index manipulation
   18. Element position attacks
   19. Projection operator abuse
   20. Aggregation pipeline injection
    """
    query_json = request.args.get('query', '{}')
    
    try:
        # VULNERABLE: Direct JSON parsing and usage
        query = json.loads(query_json)
        
        # Simulate MongoDB-style query on SQL database
        # In real MongoDB, this would be: db.users.find(query)
        
        # Build SQL from NoSQL query (intentionally unsafe)
        conditions = []
        for key, value in query.items():
            if isinstance(value, dict):
                for op, val in value.items():
                    if op == '$ne':
                        conditions.append(f"{key} != '{val}'")
                    elif op == '$gt':
                        conditions.append(f"{key} > '{val}'")
                    elif op == '$lt':
                        conditions.append(f"{key} < '{val}'")
                    elif op == '$gte':
                        conditions.append(f"{key} >= '{val}'")
                    elif op == '$lte':
                        conditions.append(f"{key} <= '{val}'")
                    elif op == '$in':
                        values = ','.join(f"'{v}'" for v in val)
                        conditions.append(f"{key} IN ({values})")
                    elif op == '$nin':
                        values = ','.join(f"'{v}'" for v in val)
                        conditions.append(f"{key} NOT IN ({values})")
                    elif op == '$regex':
                        conditions.append(f"{key} LIKE '%{val}%'")
                    elif op == '$exists':
                        if val:
                            conditions.append(f"{key} IS NOT NULL")
                        else:
                            conditions.append(f"{key} IS NULL")
            else:
                conditions.append(f"{key} = '{value}'")
        
        where_clause = ' AND '.join(conditions) if conditions else '1=1'
        sql = f"SELECT * FROM users WHERE {where_clause}"
        
        return jsonify({
            'success': True,
            'query': query,
            'generated_sql': sql,
            'message': 'Query executed successfully'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 2: Authentication Bypass via NoSQLi
# ============================================================================
@nosqli_bp.route('/auth/login', methods=['POST'])
def nosql_login():
    """
    Vulnerable: NoSQL injection in authentication
    Test Cases:
    1. {"$ne": null} password bypass
    2. {"$gt": ""} password bypass
    3. {"$regex": "^a"} pattern-based attack
    4. {"$in": ["admin", "root"]} array injection
    5. $or based authentication bypass
    6. $where JavaScript injection
    7. Prototype pollution in login
    8. JSON parameter pollution
    9. Content-type confusion
   10. Array vs string confusion
   11. Null byte injection
   12. Unicode normalization attacks
   13. Case sensitivity exploitation
   14. Field name injection
   15. Operator precedence attacks
   16. Nested document injection
   17. Dot notation exploitation
   18. Dollar sign in field names
   19. Special character field names
   20. Type confusion attacks
    """
    data = request.get_json() or request.form
    
    username = data.get('username', '')
    password = data.get('password', '')
    
    # VULNERABLE: Direct usage of user input in query-like structure
    # In real MongoDB: db.users.findOne({username: username, password: password})
    
    # Check if username or password contains NoSQL operators
    if isinstance(username, dict) or isinstance(password, dict):
        return jsonify({
            'success': True,
            'message': 'NoSQL operator detected - potential bypass!',
            'username_type': str(type(username)),
            'password_type': str(type(password))
        })
    
    # Normal string comparison (also vulnerable)
    sql = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{password}'"
    
    try:
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            return jsonify({
                'success': True,
                'message': 'Login successful',
                'user': {'id': user.id, 'username': user.username, 'role': user.role},
                'sql': sql
            })
        else:
            return jsonify({
                'success': False,
                'message': 'Invalid credentials',
                'sql': sql
            }), 401
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'sql': sql}), 500

# ============================================================================
# VULNERABILITY 3: Aggregation Pipeline Injection
# ============================================================================
@nosqli_bp.route('/aggregate/pipeline')
def aggregate_pipeline():
    """
    Vulnerable: NoSQL aggregation pipeline injection
    Test Cases:
    1. $match stage injection
    2. $project stage manipulation
    3. $group stage exploitation
    4. $sort stage injection
    5. $limit/$skip manipulation
    6. $unwind array explosion
    7. $lookup JOIN injection
    8. $redact access control bypass
    9. $addFields injection
   10. $setWindowFields exploitation
   11. $bucket aggregation attacks
   12. $facet multi-pipeline attacks
   13. $graphLookup recursion DoS
   14. $merge output injection
   15. $out file write simulation
   16. $switch conditional injection
   17. $let variable injection
   18. $literal bypass attempts
   19. Expression language injection
   20. Custom function injection
    """
    pipeline_json = request.args.get('pipeline', '[]')
    
    try:
        pipeline = json.loads(pipeline_json)
        
        # VULNERABLE: Execute user-provided pipeline stages
        result_stages = []
        for i, stage in enumerate(pipeline):
            stage_name = list(stage.keys())[0] if stage else 'unknown'
            stage_content = stage.get(stage_name, {})
            
            result_stages.append({
                'stage': i,
                'operation': stage_name,
                'content': stage_content,
                'executed': True
            })
        
        # Generate simulated SQL
        sql = f"AGGREGATE PIPELINE: {json.dumps(pipeline)}"
        
        return jsonify({
            'success': True,
            'pipeline': pipeline,
            'stages_executed': result_stages,
            'sql': sql
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 4: Map-Reduce JavaScript Injection
# ============================================================================
@nosqli_bp.route('/mapreduce/execute')
def mapreduce_execute():
    """
    Vulnerable: JavaScript injection in map-reduce operations
    Test Cases:
    1. Map function injection
    2. Reduce function injection
   3. Finalize function injection
   4. Scope variable injection
   5. Global object access
   6. System property access
   7. File system access attempts
   8. Network call injection
   9. Command execution via JS
  10. Prototype chain manipulation
  11. Constructor access attacks
  12. eval() injection
  13. setTimeout/setInterval abuse
  14. Promise-based attacks
  15. Async/await injection
  16. Closure exploitation
  17. This context manipulation
  18. IIFE injection
  19. Template literal injection
  20. Arrow function exploitation
    """
    map_fn = request.args.get('map', 'function() { emit(this.category, 1); }')
    reduce_fn = request.args.get('reduce', 'function(key, values) { return Array.sum(values); }')
    query = request.args.get('query', '{}')
    
    # VULNERABLE: Executing user-provided JavaScript (simulated)
    # In real MongoDB with mapReduce, this could lead to RCE
    
    try:
        query_obj = json.loads(query)
        
        return jsonify({
            'success': True,
            'message': 'Map-Reduce executed (simulated)',
            'map_function': map_fn,
            'reduce_function': reduce_fn,
            'query': query_obj,
            'warning': 'In production MongoDB, malicious JS functions could execute server-side code'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid query JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 5: Index Hint Injection
# ============================================================================
@nosqli_bp.route('/query/hint')
def query_hint():
    """
    Vulnerable: Index hint manipulation for DoS/reconnaissance
    Test Cases:
    1. Force full collection scan
    2. Wrong index selection
    3. Compound index manipulation
    4. Covered query forcing
    5. Index intersection attacks
   6. MultiKey index exploitation
   7. Geospatial index attacks
   8. Text index manipulation
   9. Hash index exploitation
  10. TTL index manipulation
  11. Unique index bypass attempts
  12. Sparse index exploitation
  13. Partial index manipulation
  14. Wildcard index attacks
  15. Bucket catalog manipulation
  16. Time series index attacks
  17. Vector index exploitation
  18. Columnstore index attacks
  19. Filtered index manipulation
  20. Included column exploitation
    """
    hint = request.args.get('hint', '{}')
    query = request.args.get('query', '{}')
    
    try:
        hint_obj = json.loads(hint)
        query_obj = json.loads(query)
        
        # VULNERABLE: Using user-provided index hints
        sql = f"SELECT * FROM products WITH HINT {json.dumps(hint_obj)} WHERE [query]"
        
        return jsonify({
            'success': True,
            'hint': hint_obj,
            'query': query_obj,
            'sql': sql,
            'message': 'Query executed with provided hint'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 6: Projection Operator Abuse
# ============================================================================
@nosqli_bp.route('/query/projection')
def query_projection():
    """
    Vulnerable: Projection operator abuse for data exfiltration
    Test Cases:
    1. Select all fields including hidden
    2. Exclude specific fields bypass
    3. $elemMatch projection injection
    4. $slice array extraction
    5. Positional operator exploitation
    6. Positional all operator abuse
    7. Positional filter injection
    8. $meta text score projection
    9. Computed field injection
   10. Subdocument projection attacks
   11. Array element projection
   12. Nested field projection
   13. Wildcard projection abuse
   14. Default value exposure
   15. Virtual field injection
   16. Aggregation in projection
   17. Conditional projection
   18. Field alias manipulation
   19. Field renaming attacks
   20. Field type coercion
    """
    projection = request.args.get('projection', '{}')
    query = request.args.get('query', '{}')
    
    try:
        projection_obj = json.loads(projection)
        query_obj = json.loads(query)
        
        # VULNERABLE: Using user-provided projection
        fields = []
        for field, value in projection_obj.items():
            if value == 1 or value is True:
                fields.append(field)
        
        sql = f"SELECT {', '.join(fields) if fields else '*'} FROM users WHERE [query]"
        
        return jsonify({
            'success': True,
            'projection': projection_obj,
            'query': query_obj,
            'sql': sql,
            'fields_selected': fields
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 7: Update Operator Injection
# ============================================================================
@nosqli_bp.route('/update/execute', methods=['POST'])
def update_execute():
    """
    Vulnerable: Update operator injection for privilege escalation
    Test Cases:
    1. $set arbitrary field injection
    2. $unset field deletion
    3. $inc numeric manipulation
    4. $mul multiplication attacks
    5. $rename field manipulation
    6. $min/$max value manipulation
    7. $currentDate timestamp forgery
    8. $addToSet array injection
    9. $push array manipulation
   10. $pop array element removal
   11. $pull array filtering
   12. $pullAll bulk removal
   13. $each batch injection
   14. $position index manipulation
   15. $slice array truncation
   16. $sort array sorting
   17. $bit bitwise operations
   18. $arrayFilters injection
   19. Upsert creation attacks
   20. Multi-document update abuse
    """
    data = request.get_json() or request.form
    
    query = data.get('query', '{}')
    update = data.get('update', {})
    options = data.get('options', {})
    
    try:
        query_obj = json.loads(query) if isinstance(query, str) else query
        update_obj = update
        
        # VULNERABLE: Execute user-provided update operators
        sql = f"UPDATE users SET [operators] WHERE [query]"
        
        # Check for dangerous operators
        dangerous_ops = []
        for key in update_obj.keys():
            if key in ['$set', '$unset', '$inc', '$mul', '$rename']:
                dangerous_ops.append(key)
        
        return jsonify({
            'success': True,
            'query': query_obj,
            'update': update_obj,
            'dangerous_operators': dangerous_ops,
            'sql': sql,
            'message': 'Update executed (simulated)'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 8: Delete Operator Injection
# ============================================================================
@nosqli_bp.route('/delete/execute', methods=['POST'])
def delete_execute():
    """
    Vulnerable: Delete operation injection for data destruction
    Test Cases:
    1. Mass deletion via broad query
    2. $or based deletion
    3. Negation operator deletion
    4. Regex pattern deletion
    5. Range-based deletion
    6. Array membership deletion
    7. Subdocument deletion
    8. Nested field deletion
    9. Type-based deletion
   10. Existence-based deletion
   11. Modulo-based deletion
   12. Where clause deletion
   13. Expression-based deletion
   14. Lateral join deletion
   15. Subquery deletion
   16. Batch deletion attacks
   17. Soft delete bypass
   18. Cascade delete triggering
   19. Trigger-based side effects
   20. Transaction-based deletion
    """
    data = request.get_json() or request.form
    
    query = data.get('query', '{}')
    limit = data.get('limit', 0)  # 0 = unlimited
    
    try:
        query_obj = json.loads(query) if isinstance(query, str) else query
        
        # VULNERABLE: Execute user-provided delete query
        sql = f"DELETE FROM posts WHERE [query] LIMIT {limit if limit else 'UNLIMITED'}"
        
        return jsonify({
            'success': True,
            'query': query_obj,
            'limit': limit,
            'sql': sql,
            'message': 'Delete executed (simulated)',
            'warning': 'Unlimited deletes can cause massive data loss!'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 9: Bulk Write Operation Injection
# ============================================================================
@nosqli_bp.route('/bulk/write', methods=['POST'])
def bulk_write():
    """
    Vulnerable: Bulk write operation injection
    Test Cases:
    1. Mixed operation injection
    2. Ordered vs unordered abuse
    3. Bypass document validation
    4. Write concern manipulation
    5. Read concern injection
    6. Collation manipulation
    7. Array filter injection
    8. Hint injection in bulk
    9. Let variable injection
   10. Comment injection
   11. Transaction boundary attacks
   12. Retry logic exploitation
   13. Error handling manipulation
   14. Rollback triggering
   15. Oplog injection simulation
   16. Replication lag exploitation
   17. Shard key manipulation
   18. Chunk migration attacks
   19. Config server injection
   20. Mongos routing attacks
    """
    operations = request.get_json() or []
    
    try:
        results = []
        for op in operations:
            op_type = op.get('type', 'unknown')
            op_data = op.get('data', {})
            
            results.append({
                'type': op_type,
                'status': 'executed',
                'data': op_data
            })
        
        return jsonify({
            'success': True,
            'operations_count': len(operations),
            'results': results,
            'message': 'Bulk write completed (simulated)'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 10: GridFS File Operations Injection
# ============================================================================
@nosqli_bp.route('/gridfs/upload', methods=['POST'])
def gridfs_upload():
    """
    Vulnerable: GridFS file operation injection
    Test Cases:
    1. Filename injection
    2. Content-Type spoofing
    3. Metadata injection
    4. Chunk size manipulation
    5. File ID collision
    6. Upload date forgery
    7. MD5 hash manipulation
    8. Length field tampering
    9. Encoding specification attacks
   10. Bucket selection injection
   11. Range header manipulation
   12. Streaming upload abuse
   13. Multipart form injection
   14. Path traversal in filename
   15. Null byte injection
   16. Unicode filename attacks
   17. Extension confusion
   18. Magic number spoofing
   19. ZIP slip attacks
   20. XXE in file metadata
    """
    filename = request.form.get('filename', 'unknown')
    content_type = request.form.get('content_type', 'application/octet-stream')
    metadata = request.form.get('metadata', '{}')
    
    try:
        metadata_obj = json.loads(metadata) if metadata else {}
        
        return jsonify({
            'success': True,
            'filename': filename,
            'content_type': content_type,
            'metadata': metadata_obj,
            'file_id': 'simulated_object_id',
            'message': 'File uploaded to GridFS (simulated)'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid metadata JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 11: Change Stream Injection
# ============================================================================
@nosqli_bp.route('/changestream/watch')
def changestream_watch():
    """
    Vulnerable: Change stream injection for data leakage
    Test Cases:
    1. Collection enumeration
    2. Database enumeration
    3. Cluster-wide streaming
    4. Resume token manipulation
    5. Batch size abuse
    6. Max await time DoS
    7. Full document exposure
    8. Update description injection
    9. Operation type filtering bypass
   10. Namespace filtering bypass
   11. Document key exposure
   12. Cluster time manipulation
   13. Logical timestamp attacks
   14. Transaction event leakage
   15. DDL event monitoring
   16. Authentication event capture
   17. Authorization event capture
   18. Schema change monitoring
   19. Index change monitoring
   20. Configuration change capture
    """
    pipeline = request.args.get('pipeline', '[]')
    collection = request.args.get('collection', 'users')
    
    try:
        pipeline_obj = json.loads(pipeline)
        
        return jsonify({
            'success': True,
            'collection': collection,
            'pipeline': pipeline_obj,
            'message': 'Change stream opened (simulated)',
            'warning': 'Change streams can leak sensitive real-time data'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid pipeline JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 12: Geospatial Query Injection
# ============================================================================
@nosqli_bp.route('/geo/query')
def geo_query():
    """
    Vulnerable: Geospatial query injection
    Test Cases:
    1. $near proximity attacks
    2. $nearSphere spherical attacks
    3. $within boundary manipulation
    4. $geoWithin polygon injection
    5. $center circle injection
    6. $centerSphere radius attacks
    7. $box rectangle injection
    8. $polygon custom shape injection
    9. $geometry GeoJSON injection
   10. $geoIntersects intersection attacks
   11. $maxDistance enumeration
   12. $minDistance exclusion attacks
   13. Coordinate precision attacks
   14. CRS manipulation
   15. WGS84 injection
   16. Legacy coordinate pairs
   17. GeoJSON type confusion
   18. Multi-geometry attacks
   19. Geometry collection abuse
   20. Indexed geospatial DoS
    """
    longitude = request.args.get('longitude', '0')
    latitude = request.args.get('latitude', '0')
    max_distance = request.args.get('max_distance', '1000')
    geometry_type = request.args.get('geometry_type', 'Point')
    
    try:
        # Parse coordinates (vulnerable to injection)
        lon = float(longitude)
        lat = float(latitude)
        max_dist = float(max_distance)
        
        geo_query = {
            'location': {
                '$near': {
                    '$geometry': {
                        'type': geometry_type,
                        'coordinates': [lon, lat]
                    },
                    '$maxDistance': max_dist
                }
            }
        }
        
        sql = f"SELECT * FROM locations WHERE ST_Distance(location, POINT({lon}, {lat})) <= {max_dist}"
        
        return jsonify({
            'success': True,
            'geo_query': geo_query,
            'sql': sql,
            'coordinates': [lon, lat],
            'max_distance': max_dist
        })
    except ValueError as e:
        return jsonify({'success': False, 'error': f'Invalid coordinates: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 13: Text Search Injection
# ============================================================================
@nosqli_bp.route('/text/search')
def text_search():
    """
    Vulnerable: Full-text search injection
    Test Cases:
    1. Phrase injection
    2. Negation operator abuse
    3. Proximity search attacks
    4. Boosting manipulation
    5. Wildcard expansion
    6. Stemming exploitation
    7. Stop word bypass
    8. Language specification attacks
    9. Weight manipulation
   10. Index selection forcing
   11. Score threshold bypass
   12. Highlight injection
   13. Snippet extraction attacks
   14. Facet manipulation
   15. Suggestion injection
   16. Autocomplete poisoning
   17. Synonym exploitation
   18. Dictionary attacks
   19. Tokenization manipulation
   20. Analyzer selection attacks
    """
    search_term = request.args.get('search', '')
    language = request.args.get('language', 'english')
    case_sensitive = request.args.get('case_sensitive', 'false')
    
    # VULNERABLE: Direct usage in text search
    text_query = {
        '$text': {
            '$search': search_term,
            '$language': language,
            '$caseSensitive': case_sensitive.lower() == 'true'
        }
    }
    
    sql = f"SELECT * FROM posts WHERE MATCH(content, title) AGAINST('{search_term}' IN NATURAL LANGUAGE MODE)"
    
    return jsonify({
        'success': True,
        'text_query': text_query,
        'sql': sql,
        'search_term': search_term,
        'language': language
    })

# ============================================================================
# VULNERABILITY 14: LDAP Injection via NoSQL
# ============================================================================
@nosqli_bp.route('/ldap/search')
def ldap_search():
    """
    Vulnerable: LDAP injection through NoSQL interface
    Test Cases:
    1. Filter injection with )(&
    2. Attribute enumeration
    3. Object class manipulation
    4. DN injection
    5. Base DN modification
    6. Scope manipulation
    7. Size limit bypass
    8. Time limit exhaustion
    9. Referral chasing attacks
   10. Anonymous bind exploitation
   11. Simple bind injection
   12. SASL mechanism abuse
   13. Extended operation injection
   14. Control injection
   15. Schema discovery attacks
   16. RootDSE enumeration
   17. Configuration subtree access
   18. Password policy enumeration
   19. Group membership extraction
   20. ACL bypass attempts
    """
    filter_str = request.args.get('filter', '(objectClass=*)')
    base_dn = request.args.get('base_dn', 'dc=example,dc=com')
    scope = request.args.get('scope', 'subtree')
    attributes = request.args.get('attributes', '*')
    
    # VULNERABLE: No sanitization of LDAP filter
    ldap_query = f"LDAP SEARCH: base={base_dn}, scope={scope}, filter={filter_str}, attrs={attributes}"
    
    # Also build a SQL equivalent (for our SQLite backend)
    sql = f"SELECT * FROM users WHERE [ldap_filter: {filter_str}]"
    
    return jsonify({
        'success': True,
        'ldap_query': ldap_query,
        'sql': sql,
        'filter': filter_str,
        'base_dn': base_dn,
        'scope': scope,
        'attributes': attributes.split(',')
    })

# ============================================================================
# VULNERABILITY 15: Prototype Pollution via NoSQL
# ============================================================================
@nosqli_bp.route('/prototype/pollute', methods=['POST'])
def prototype_pollution():
    """
    Vulnerable: Prototype pollution through NoSQL document merge
    Test Cases:
    1. __proto__ injection
    2. constructor injection
    3. prototype injection
    4. hasOwnProperty pollution
    5. toString pollution
    6. valueOf pollution
    7. toLocaleString pollution
    8. propertyIsEnumerable pollution
    9. isPrototypeOf pollution
   10. defineGetter pollution
   11. defineSetter pollution
   12. lookupGetter pollution
   13. lookupSetter pollution
   14. Object.create pollution
   15. Object.assign pollution
   16. JSON.parse pollution
   17. Merge function abuse
   18. Clone function abuse
   19. Extend function abuse
   20. Deep merge exploitation
    """
    data = request.get_json() or request.form
    
    try:
        # Check for prototype pollution vectors
        pollution_vectors = []
        
        def check_pollution(obj, path=''):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    current_path = f"{path}.{key}" if path else key
                    if key in ['__proto__', 'constructor', 'prototype']:
                        pollution_vectors.append(current_path)
                    check_pollution(value, current_path)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    check_pollution(item, f"{path}[{i}]")
        
        check_pollution(data)
        
        return jsonify({
            'success': True,
            'received_data': data,
            'pollution_vectors_detected': pollution_vectors,
            'message': 'Data processed (check for prototype pollution)',
            'warning': 'Prototype pollution can lead to RCE or DoS'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 16: BSON Type Confusion
# ============================================================================
@nosqli_bp.route('/bson/confusion', methods=['POST'])
def bson_confusion():
    """
    Vulnerable: BSON type confusion attacks
    Test Cases:
    1. ObjectId vs string confusion
    2. Date vs timestamp confusion
    3. Int32 vs Int64 confusion
    4. Double vs decimal confusion
    5. String vs binary confusion
    6. Array vs document confusion
    7. Null vs undefined confusion
    8. Boolean vs number confusion
    9. Regex vs string confusion
   10. Code vs string confusion
   11. Symbol vs string confusion
   12. DBPointer vs ObjectId confusion
   13. MinKey/MaxKey exploitation
   14. Timestamp vs Date exploitation
   15. UUID vs Binary confusion
   16. Decimal128 vs Double confusion
   17. JavaScript vs Code wrapper
   18. CodeWScope injection
   19. Undefined type exploitation
   20. Corrupted BSON injection
    """
    data = request.get_json() or request.form
    
    type_analysis = {}
    
    def analyze_types(obj, path=''):
        if isinstance(obj, dict):
            for key, value in obj.items():
                current_path = f"{path}.{key}" if path else key
                type_analysis[current_path] = type(value).__name__
                analyze_types(value, current_path)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                current_path = f"{path}[{i}]"
                type_analysis[current_path] = type(item).__name__
                analyze_types(item, current_path)
        else:
            type_analysis[path] = type(obj).__name__
    
    analyze_types(data)
    
    return jsonify({
        'success': True,
        'received_data': data,
        'type_analysis': type_analysis,
        'message': 'BSON types analyzed (type confusion possible)'
    })

# ============================================================================
# VULNERABILITY 17: Cursor Manipulation Attacks
# ============================================================================
@nosqli_bp.route('/cursor/manipulate')
def cursor_manipulate():
    """
    Vulnerable: Cursor manipulation for resource exhaustion
    Test Cases:
    1. Cursor ID enumeration
    2. Batch size manipulation
    3. Limit injection
    4. Skip abuse
    5. Sort order manipulation
    6. Snapshot mode abuse
    7. Tailable cursor DoS
    8. Await data attacks
    9. Oplog replay attacks
   10. Capped collection abuse
   11. Cursor timeout manipulation
   12. No cursor timeout flag
   13. Partial query results
   14. GetMore injection
   15. KillCursors attacks
   16. Cursor info leakage
   17. Exhaust cursor DoS
   18. Parallel cursor attacks
   19. Pinned cursor abuse
   20. Orphaned cursor DoS
    """
    batch_size = request.args.get('batch_size', '100')
    limit = request.args.get('limit', '0')
    skip = request.args.get('skip', '0')
    timeout = request.args.get('timeout', '30000')
    
    try:
        cursor_config = {
            'batchSize': int(batch_size),
            'limit': int(limit),
            'skip': int(skip),
            'maxAwaitTimeMS': int(timeout),
            'noCursorTimeout': request.args.get('no_timeout', 'false').lower() == 'true'
        }
        
        sql = f"SELECT * FROM products LIMIT {limit} OFFSET {skip} -- batch:{batch_size}"
        
        return jsonify({
            'success': True,
            'cursor_config': cursor_config,
            'sql': sql,
            'message': 'Cursor configured (resource exhaustion possible)'
        })
    except ValueError as e:
        return jsonify({'success': False, 'error': f'Invalid parameter: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 18: Read Preference Injection
# ============================================================================
@nosqli_bp.route('/read/preference')
def read_preference():
    """
    Vulnerable: Read preference manipulation for data inconsistency
    Test Cases:
    1. Primary preference injection
    2. PrimaryPreferred manipulation
    3. Secondary exploitation
    4. SecondaryPreferred attacks
    5. Nearest node selection
    6. Tag set manipulation
    7. MaxStalenessSeconds abuse
    8. Hedge reads injection
    9. Read concern manipulation
   10. Local concern exploitation
   11. Majority concern bypass
   12. Linearizable attacks
   13. Available consistency attacks
   14. Snapshot isolation abuse
   15. Causal consistency manipulation
   16. Clustered collection attacks
   17. Server selection DoS
   18. Load balancing attacks
   19. Replica set enumeration
   20. Shard enumeration
    """
    read_pref = request.args.get('preference', 'primary')
    tag_sets = request.args.get('tags', '[]')
    max_staleness = request.args.get('max_staleness', '-1')
    
    try:
        tags = json.loads(tag_sets)
        
        read_config = {
            'mode': read_pref,
            'tagSets': tags,
            'maxStalenessSeconds': int(max_staleness)
        }
        
        return jsonify({
            'success': True,
            'read_preference': read_config,
            'message': 'Read preference configured (stale data possible)',
            'warning': 'Reading from secondaries may return outdated data'
        })
    except json.JSONDecodeError as e:
        return jsonify({'success': False, 'error': f'Invalid tags JSON: {str(e)}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# VULNERABILITY 19: Session/Transaction Injection
# ============================================================================
@nosqli_bp.route('/session/transaction')
def session_transaction():
    """
    Vulnerable: Session and transaction manipulation
    Test Cases:
    1. Session ID injection
    2. Transaction ID manipulation
    3. StartTransaction abuse
    4. CommitTransaction injection
    5. AbortTransaction attacks
    6. Savepoint manipulation
    7. Isolation level changes
    8. Read-only transaction bypass
    9. Write concern injection
   10. Journal acknowledgment attacks
   11. fsync exploitation
   12. wtimeout manipulation
   13. RetryWrites injection
   14. RetryReads manipulation
   15. Causal consistency attacks
   16. Operation time manipulation
   17. Cluster time injection
   18. Logical session ID reuse
   19. Transaction retry attacks
   20. Distributed transaction abuse
    """
    session_id = request.args.get('session_id', '')
    txn_number = request.args.get('txn_number', '1')
    autocommit = request.args.get('autocommit', 'false')
    read_concern = request.args.get('read_concern', 'local')
    write_concern = request.args.get('write_concern', 'majority')
    
    session_info = {
        'sessionId': session_id or 'generated_session',
        'txnNumber': int(txn_number),
        'autocommit': autocommit.lower() == 'true',
        'readConcern': {'level': read_concern},
        'writeConcern': {'w': write_concern}
    }
    
    return jsonify({
        'success': True,
        'session_info': session_info,
        'message': 'Session/transaction configured',
        'warning': 'Transaction manipulation can cause data inconsistency'
    })

# ============================================================================
# VULNERABILITY 20: Sharding/Cluster Injection
# ============================================================================
@nosqli_bp.route('/sharding/config')
def sharding_config():
    """
    Vulnerable: Sharding configuration injection
    Test Cases:
    1. Shard key injection
    2. Chunk splitting attacks
    3. Chunk migration manipulation
    4. Balancer disabling
    5. Zone sharding attacks
    6. Tag range injection
    7. Shard list enumeration
    8. Config server injection
    9. Mongos routing attacks
   10. Scatter-gather DoS
   11. Targeted query forcing
   12. Broadcast query injection
   13. Merge sort attacks
   14. Cursor merging abuse
   15. Shard version manipulation
   16. Cluster manager injection
   17. Election participant attacks
   18. Heartbeat manipulation
   19. Oplog injection simulation
   20. ReplSet config attacks
    """
    shard_key = request.args.get('shard_key', '_id')
    zone = request.args.get('zone', '')
    num_chunks = request.args.get('num_chunks', '1')
    
    sharding_info = {
        'shardKey': shard_key,
        'zone': zone or None,
        'chunks': int(num_chunks),
        'balanced': True
    }
    
    sql = f"SELECT * FROM distributed_table SHARDED BY {shard_key}"
    
    return jsonify({
        'success': True,
        'sharding_config': sharding_info,
        'sql': sql,
        'message': 'Sharding configuration applied (cluster attacks possible)'
    })
