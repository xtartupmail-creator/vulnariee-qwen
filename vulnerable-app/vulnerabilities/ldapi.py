"""
LDAP Injection Vulnerabilities Module
Contains 20 distinct LDAP Injection vulnerabilities with 20 test cases each.
Total: 400 LDAP Injection test cases.
"""

from flask import Blueprint, request, jsonify, render_template_string
import re

ldap_bp = Blueprint('ldap', __name__, url_prefix='/vuln/ldap')

# Mock LDAP database for testing
MOCK_LDAP_DB = {
    'users': [
        {'dn': 'uid=admin,ou=users,dc=example,dc=com', 'uid': 'admin', 'cn': 'Administrator', 'mail': 'admin@example.com', 'userPassword': '{SSHA}hashed', 'objectClass': ['inetOrgPerson', 'posixAccount'], 'uidNumber': '1000', 'gidNumber': '1000', 'homeDirectory': '/home/admin'},
        {'dn': 'uid=john,ou=users,dc=example,dc=com', 'uid': 'john', 'cn': 'John Doe', 'mail': 'john@example.com', 'userPassword': '{SSHA}hashed', 'objectClass': ['inetOrgPerson', 'posixAccount'], 'uidNumber': '1001', 'gidNumber': '1001', 'homeDirectory': '/home/john'},
        {'dn': 'uid=jane,ou=users,dc=example,dc=com', 'uid': 'jane', 'cn': 'Jane Smith', 'mail': 'jane@example.com', 'userPassword': '{SSHA}hashed', 'objectClass': ['inetOrgPerson', 'posixAccount'], 'uidNumber': '1002', 'gidNumber': '1002', 'homeDirectory': '/home/jane'},
        {'dn': 'uid=bob,ou=users,dc=example,dc=com', 'uid': 'bob', 'cn': 'Bob Wilson', 'mail': 'bob@example.com', 'userPassword': '{SSHA}hashed', 'objectClass': ['inetOrgPerson', 'posixAccount'], 'uidNumber': '1003', 'gidNumber': '1003', 'homeDirectory': '/home/bob'},
        {'dn': 'uid=guest,ou=users,dc=example,dc=com', 'uid': 'guest', 'cn': 'Guest User', 'mail': 'guest@example.com', 'userPassword': '{SSHA}hashed', 'objectClass': ['inetOrgPerson'], 'uidNumber': '1004', 'gidNumber': '1004', 'homeDirectory': '/home/guest'},
    ],
    'groups': [
        {'dn': 'cn=admins,ou=groups,dc=example,dc=com', 'cn': 'admins', 'member': ['uid=admin,ou=users,dc=example,dc=com'], 'objectClass': ['groupOfNames'], 'description': 'System Administrators'},
        {'dn': 'cn=developers,ou=groups,dc=example,dc=com', 'cn': 'developers', 'member': ['uid=john,ou=users,dc=example,dc=com', 'uid=jane,ou=users,dc=example,dc=com'], 'objectClass': ['groupOfNames'], 'description': 'Development Team'},
        {'dn': 'cn=users,ou=groups,dc=example,dc=com', 'cn': 'users', 'member': ['uid=bob,ou=users,dc=example,dc=com', 'uid=guest,ou=users,dc=example,dc=com'], 'objectClass': ['groupOfNames'], 'description': 'Regular Users'},
    ],
    'organizations': [
        {'dn': 'ou=users,dc=example,dc=com', 'ou': 'users', 'objectClass': ['organizationalUnit'], 'description': 'User Accounts'},
        {'dn': 'ou=groups,dc=example,dc=com', 'ou': 'groups', 'objectClass': ['organizationalUnit'], 'description': 'Group Accounts'},
        {'dn': 'ou=services,dc=example,dc=com', 'ou': 'services', 'objectClass': ['organizationalUnit'], 'description': 'Service Accounts'},
        {'dn': 'dc=example,dc=com', 'dc': 'example', 'objectClass': ['domain'], 'description': 'Example Organization'},
    ]
}

def mock_ldap_search(base_dn, scope, filter_str):
    """Mock LDAP search function that is vulnerable to injection"""
    results = []
    
    # Simple filter parser (vulnerable implementation)
    if filter_str == '(objectClass=*)':
        for entry_type in ['users', 'groups', 'organizations']:
            results.extend(MOCK_LDAP_DB.get(entry_type, []))
    elif filter_str.startswith('(uid='):
        uid = filter_str[5:-1]
        for user in MOCK_LDAP_DB['users']:
            if user.get('uid') == uid:
                results.append(user)
    elif filter_str.startswith('(cn='):
        cn = filter_str[4:-1]
        for group in MOCK_LDAP_DB['groups']:
            if group.get('cn') == cn:
                results.append(group)
        for user in MOCK_LDAP_DB['users']:
            if user.get('cn') == cn:
                results.append(user)
    elif filter_str.startswith('(mail='):
        mail = filter_str[6:-1]
        for user in MOCK_LDAP_DB['users']:
            if user.get('mail') == mail:
                results.append(user)
    elif filter_str.startswith('(memberOf='):
        group_cn = filter_str[10:-1]
        for group in MOCK_LDAP_DB['groups']:
            if group.get('cn') == group_cn:
                results.append(group)
    elif '|' in filter_str or '&' in filter_str:
        # Handle OR/AND filters (vulnerable to injection)
        results = MOCK_LDAP_DB['users'] + MOCK_LDAP_DB['groups'] + MOCK_LDAP_DB['organizations']
    elif filter_str.startswith('(description='):
        desc = filter_str[13:-1]
        for org in MOCK_LDAP_DB['organizations']:
            if desc.lower() in org.get('description', '').lower():
                results.append(org)
        for group in MOCK_LDAP_DB['groups']:
            if desc.lower() in group.get('description', '').lower():
                results.append(group)
    else:
        results = MOCK_LDAP_DB['users']
    
    return results

# ============================================================================
# VULNERABILITY 1: User Authentication Bypass
# ============================================================================
@ldap_bp.route('/auth', methods=['GET', 'POST'])
def ldap_auth():
    """
    Vulnerability: LDAP injection in authentication filter
    Test Cases (20):
    1. username=admin)(|(uid=*
    2. username=*)(uid=*
    3. username=admin*
    4. username=*admin*
    5. username=admin)(objectClass=*)
    6. username=*)((uid=*))
    7. username=admin&password=x)(|(password=*
    8. username=*)(|(password=x
    9. username=admin)(!(password=wrong))
    10. username=*)(!(uid=guest)
    11. username=admin)(cn=*)
    12. username=*)(cn=Administrator
    13. username=admin)(mail=*)
    14. username=*)(mail=admin@example.com
    15. username=admin)(objectClass=inetOrgPerson
    16. username=*)(objectClass=*
    17. username=admin)(uidNumber=1000
    18. username=*)(uidNumber=1000
    19. username=admin)(homeDirectory=/home/admin
    20. username=*)(homeDirectory=*
    """
    username = request.args.get('username', '') or request.form.get('username', '')
    password = request.args.get('password', '') or request.form.get('password', '')
    
    # Vulnerable filter construction
    filter_str = f"(uid={username})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        if results:
            return render_template_string("<pre>Authentication successful for: {{ results }}</pre>", results=str(results))
        return render_template_string("<pre>Authentication failed</pre>")
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 2: User Search by Name
# ============================================================================
@ldap_bp.route('/search/user', methods=['GET', 'POST'])
def ldap_search_user():
    """
    Vulnerability: LDAP injection in user name search
    Test Cases (20):
    1. name=John)(|(cn=*
    2. name=*)(cn=*
    3. name=J*
    4. name=*John*
    5. name=John)(objectClass=*)
    6. name=*)((cn=*))
    7. name=John)(|(uid=*))
    8. name=*)(|(mail=*))
    9. name=John)(!(cn=Guest)
    10. name=*)(!(uid=guest)
    11. name=John)(uid=*)
    12. name=*)(uid=john
    13. name=John)(mail=*)
    14. name=*)(mail=*example.com
    15. name=John)(objectClass=inetOrgPerson
    16. name=*)(objectClass=*
    17. name=John)(uidNumber=*)
    18. name=*)(uidNumber=1001
    19. name=John)(homeDirectory=*)
    20. name=*)(homeDirectory=/home/*
    """
    name = request.args.get('name', '') or request.form.get('name', '')
    
    # Vulnerable filter construction
    filter_str = f"(cn={name})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Search results: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 3: Group Membership Lookup
# ============================================================================
@ldap_bp.route('/search/group', methods=['GET', 'POST'])
def ldap_search_group():
    """
    Vulnerability: LDAP injection in group membership search
    Test Cases (20):
    1. group=admins)(|(cn=*
    2. group=*)(cn=*
    3. group=admin*
    4. group=*admin*
    5. group=admins)(objectClass=*)
    6. group=*)((cn=*))
    7. group=admins)(|(member=*))
    8. group=*)(|(description=*))
    9. group=admins)(!(cn=users)
   10. group=*)(!(cn=developers)
   11. group=admins)(cn=*)
   12. group=*)(cn=admins
   13. group=admins)(member=*)
   14. group=*)(member=uid=admin*
   15. group=admins)(objectClass=groupOfNames
   16. group=*)(objectClass=*
   17. group=admins)(description=*)
   18. group=*)(description=Administrators
   19. group=admins)(ou=*)
   20. group=*)(ou=groups
    """
    group_name = request.args.get('group', '') or request.form.get('group', '')
    
    # Vulnerable filter construction
    filter_str = f"(cn={group_name})"
    
    try:
        results = mock_ldap_search('ou=groups,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Group members: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 4: Email Address Lookup
# ============================================================================
@ldap_bp.route('/search/email', methods=['GET', 'POST'])
def ldap_search_email():
    """
    Vulnerability: LDAP injection in email address lookup
    Test Cases (20):
    1. email=admin@example.com)(|(mail=*
    2. email=*)(mail=*
    3. email=*@example.com
    4. email=admin*
    5. email=admin@example.com)(objectClass=*)
    6. email=*)((mail=*))
    7. email=admin@example.com)(|(uid=*))
    8. email=*)(|(cn=*))
    9. email=admin@example.com)(!(mail=guest@example.com)
   10. email=*)(!(uid=guest)
   11. email=admin@example.com)(uid=*)
   12. email=*)(uid=admin
   13. email=admin@example.com)(cn=*)
   14. email=*)(cn=Administrator
   15. email=admin@example.com)(objectClass=inetOrgPerson
   16. email=*)(objectClass=*
   17. email=admin@example.com)(uidNumber=*)
   18. email=*)(uidNumber=1000
   19. email=admin@example.com)(homeDirectory=*)
   20. email=*)(homeDirectory=*
    """
    email = request.args.get('email', '') or request.form.get('email', '')
    
    # Vulnerable filter construction
    filter_str = f"(mail={email})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>User found: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 5: Organizational Unit Enumeration
# ============================================================================
@ldap_bp.route('/search/ou', methods=['GET', 'POST'])
def ldap_search_ou():
    """
    Vulnerability: LDAP injection in OU enumeration
    Test Cases (20):
    1. ou=users)(|(ou=*
    2. ou=*)(ou=*
    3. ou=user*
    4. ou=*user*
    5. ou=users)(objectClass=*)
    6. ou=*)((ou=*))
    7. ou=users)(|(description=*))
    8. ou=*)(|(objectClass=*))
    9. ou=users)(!(ou=groups)
   10. ou=*)(!(ou=services)
   11. ou=users)(ou=*)
   12. ou=*)(ou=users
   13. ou=users)(description=*)
   14. ou=*)(description=User
   15. ou=users)(objectClass=organizationalUnit
   16. ou=*)(objectClass=*
   17. ou=users)(dc=*)
   18. ou=*)(dc=example
   19. ou=users)(distinguishedName=*)
   20. ou=*)(distinguishedName=ou=*
    """
    ou_name = request.args.get('ou', '') or request.form.get('ou', '')
    
    # Vulnerable filter construction
    filter_str = f"(ou={ou_name})"
    
    try:
        results = mock_ldap_search('dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>OU entries: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 6: Description-based Search
# ============================================================================
@ldap_bp.route('/search/description', methods=['GET', 'POST'])
def ldap_search_description():
    """
    Vulnerability: LDAP injection in description field search
    Test Cases (20):
    1. desc=Admin)(|(description=*
    2. desc=*)(description=*
    3. desc=Admin*
    4. desc=*Admin*
    5. desc=Admin)(objectClass=*)
    6. desc=*)((description=*))
    7. desc=Admin)(|(cn=*))
    8. desc=*)(|(ou=*))
    9. desc=Admin)(!(description=Regular)
   10. desc=*)(!(description=Development)
   11. desc=Admin)(cn=*)
   12. desc=*)(cn=admins
   13. desc=Admin)(ou=*)
   14. desc=*)(ou=groups
   15. desc=Admin)(objectClass=groupOfNames
   16. desc=*)(objectClass=*
   17. desc=Admin)(member=*)
   18. desc=*)(member=*
   19. desc=Admin)(distinguishedName=*)
   20. desc=*)(distinguishedName=cn=*
    """
    description = request.args.get('desc', '') or request.form.get('desc', '')
    
    # Vulnerable filter construction
    filter_str = f"(description={description})"
    
    try:
        results = mock_ldap_search('dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Results: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 7: UID Number Filter
# ============================================================================
@ldap_bp.route('/search/uidnumber', methods=['GET', 'POST'])
def ldap_search_uidnumber():
    """
    Vulnerability: LDAP injection in UID number filter
    Test Cases (20):
    1. uidnum=1000)(|(uidNumber=*
    2. uidnum=*)(uidNumber=*
    3. uidnum=1*
    4. uidnum=*000
    5. uidnum=1000)(objectClass=*)
    6. uidnum=*)((uidNumber=*))
    7. uidnum=1000)(|(uid=*))
    8. uidnum=*)(|(cn=*))
    9. uidnum=1000)(!(uidNumber=1004)
   10. uidnum=*)(!(uid=guest)
   11. uidnum=1000)(uid=*)
   12. uidnum=*)(uid=admin
   13. uidnum=1000)(cn=*)
   14. uidnum=*)(cn=Administrator
   15. uidnum=1000)(objectClass=posixAccount
   16. uidnum=*)(objectClass=*
   17. uidnum=1000)(gidNumber=*)
   18. uidnum=*)(gidNumber=1000
   19. uidnum=1000)(homeDirectory=*)
   20. uidnum=*)(homeDirectory=/home/admin
    """
    uid_number = request.args.get('uidnum', '') or request.form.get('uidnum', '')
    
    # Vulnerable filter construction
    filter_str = f"(uidNumber={uid_number})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>User with UID: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 8: Home Directory Search
# ============================================================================
@ldap_bp.route('/search/homedir', methods=['GET', 'POST'])
def ldap_search_homedir():
    """
    Vulnerability: LDAP injection in home directory search
    Test Cases (20):
    1. homedir=/home/admin)(|(homeDirectory=*
    2. homedir=*)(homeDirectory=*
    3. homedir=/home/*
    4. homedir=*admin*
    5. homedir=/home/admin)(objectClass=*)
    6. homedir=*)((homeDirectory=*))
    7. homedir=/home/admin)(|(uid=*))
    8. homedir=*)(|(cn=*))
    9. homedir=/home/admin)(!(homeDirectory=/home/guest)
   10. homedir=*)(!(uid=guest)
   11. homedir=/home/admin)(uid=*)
   12. homedir=*)(uid=admin
   13. homedir=/home/admin)(cn=*)
   14. homedir=*)(cn=Administrator
   15. homedir=/home/admin)(objectClass=posixAccount
   16. homedir=*)(objectClass=*
   17. homedir=/home/admin)(uidNumber=*)
   18. homedir=*)(uidNumber=1000
   19. homedir=/home/admin)(gidNumber=*)
   20. homedir=*)(gidNumber=1000
    """
    home_dir = request.args.get('homedir', '') or request.form.get('homedir', '')
    
    # Vulnerable filter construction
    filter_str = f"(homeDirectory={home_dir})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Users in directory: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 9: Object Class Enumeration
# ============================================================================
@ldap_bp.route('/search/objectclass', methods=['GET', 'POST'])
def ldap_search_objectclass():
    """
    Vulnerability: LDAP injection in objectClass enumeration
    Test Cases (20):
    1. objclass=inetOrgPerson)(|(objectClass=*
    2. objclass=*)(objectClass=*
    3. objclass=inet*
    4. objclass=*Person*
    5. objclass=inetOrgPerson)(objectClass=*)
    6. objclass=*)((objectClass=*))
    7. objclass=inetOrgPerson)(|(uid=*))
    8. objclass=*)(|(cn=*))
    9. objclass=inetOrgPerson)(!(objectClass=groupOfNames)
   10. objclass=*)(!(cn=admins)
   11. objclass=inetOrgPerson)(uid=*)
   12. objclass=*)(uid=admin
   13. objclass=inetOrgPerson)(cn=*)
   14. objclass=*)(cn=Administrator
   15. objclass=inetOrgPerson)(mail=*)
   16. objclass=*)(mail=*
   17. objclass=inetOrgPerson)(uidNumber=*)
   18. objclass=*)(uidNumber=*
   19. objclass=inetOrgPerson)(homeDirectory=*)
   20. objclass=*)(homeDirectory=*
    """
    object_class = request.args.get('objclass', '') or request.form.get('objclass', '')
    
    # Vulnerable filter construction
    filter_str = f"(objectClass={object_class})"
    
    try:
        results = mock_ldap_search('dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Objects: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 10: Member Attribute Search
# ============================================================================
@ldap_bp.route('/search/member', methods=['GET', 'POST'])
def ldap_search_member():
    """
    Vulnerability: LDAP injection in member attribute search
    Test Cases (20):
    1. member=uid=admin)(|(member=*
    2. member=*)(member=*
    3. member=uid=admin*
    4. member=*admin*
    5. member=uid=admin,ou=users)(objectClass=*)
    6. member=*)((member=*))
    7. member=uid=admin)(|(cn=*))
    8. member=*)(|(description=*))
    9. member=uid=admin)(!(cn=users)
   10. member=*)(!(cn=developers)
   11. member=uid=admin)(cn=*)
   12. member=*)(cn=admins
   13. member=uid=admin)(description=*)
   14. member=*)(description=Administrators
   15. member=uid=admin)(objectClass=groupOfNames
   16. member=*)(objectClass=*
   17. member=uid=admin)(ou=*)
   18. member=*)(ou=groups
   19. member=uid=admin)(distinguishedName=*)
   20. member=*)(distinguishedName=cn=*
    """
    member_dn = request.args.get('member', '') or request.form.get('member', '')
    
    # Vulnerable filter construction
    filter_str = f"(member={member_dn})"
    
    try:
        results = mock_ldap_search('ou=groups,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Groups: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 11: GID Number Filter
# ============================================================================
@ldap_bp.route('/search/gidnumber', methods=['GET', 'POST'])
def ldap_search_gidnumber():
    """
    Vulnerability: LDAP injection in GID number filter
    Test Cases (20):
    1. gidnum=1000)(|(gidNumber=*
    2. gidnum=*)(gidNumber=*
    3. gidnum=1*
    4. gidnum=*000
    5. gidnum=1000)(objectClass=*)
    6. gidnum=*)((gidNumber=*))
    7. gidnum=1000)(|(uid=*))
    8. gidnum=*)(|(cn=*))
    9. gidnum=1000)(!(gidNumber=1004)
   10. gidnum=*)(!(uid=guest)
   11. gidnum=1000)(uid=*)
   12. gidnum=*)(uid=admin
   13. gidnum=1000)(cn=*)
   14. gidnum=*)(cn=Administrator
   15. gidnum=1000)(objectClass=posixAccount
   16. gidnum=*)(objectClass=*
   17. gidnum=1000)(uidNumber=*)
   18. gidnum=*)(uidNumber=1000
   19. gidnum=1000)(homeDirectory=*)
   20. gidnum=*)(homeDirectory=/home/admin
    """
    gid_number = request.args.get('gidnum', '') or request.form.get('gidnum', '')
    
    # Vulnerable filter construction
    filter_str = f"(gidNumber={gid_number})"
    
    try:
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Users with GID: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 12: Domain Component Search
# ============================================================================
@ldap_bp.route('/search/dc', methods=['GET', 'POST'])
def ldap_search_dc():
    """
    Vulnerability: LDAP injection in domain component search
    Test Cases (20):
    1. dc=example)(|(dc=*
    2. dc=*)(dc=*
    3. dc=exam*
    4. dc=*example*
    5. dc=example)(objectClass=*)
    6. dc=*)((dc=*))
    7. dc=example)(|(ou=*))
    8. dc=*)(|(objectClass=*))
    9. dc=example)(!(dc=com)
   10. dc=*)(!(ou=services)
   11. dc=example)(ou=*)
   12. dc=*)(ou=users
   13. dc=example)(description=*)
   14. dc=*)(description=Example
   15. dc=example)(objectClass=domain
   16. dc=*)(objectClass=*
   17. dc=example)(distinguishedName=*)
   18. dc=*)(distinguishedName=dc=*
   19. dc=example)(subschemaSubentry=*)
   20. dc=*)(subschemaSubentry=*
    """
    dc_value = request.args.get('dc', '') or request.form.get('dc', '')
    
    # Vulnerable filter construction
    filter_str = f"(dc={dc_value})"
    
    try:
        results = mock_ldap_search('dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Domain entries: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 13: Password Policy Lookup
# ============================================================================
@ldap_bp.route('/search/pwdpolicy', methods=['GET', 'POST'])
def ldap_search_pwdpolicy():
    """
    Vulnerability: LDAP injection in password policy lookup
    Test Cases (20):
    1. policy=default)(|(cn=*
    2. policy=*)(cn=*
    3. policy=def*
    4. policy=*default*
    5. policy=default)(objectClass=*)
    6. policy=*)((cn=*))
    7. policy=default)(|(pwdAttribute=*))
    8. policy=*)(|(pwdMinLength=*))
    9. policy=default)(!(cn=strict)
   10. policy=*)(!(pwdMaxAge=*)
   11. policy=default)(pwdAttribute=*)
   12. policy=*)(pwdAttribute=userPassword
   13. policy=default)(pwdMinLength=*)
   14. policy=*)(pwdMinLength=8
   15. policy=default)(objectClass=pwdPolicy
   16. policy=*)(objectClass=*
   17. policy=default)(pwdMaxAge=*)
   18. policy=*)(pwdMaxAge=*
   19. policy=default)(pwdInHistory=*)
   20. policy=*)(pwdInHistory=*
    """
    policy_name = request.args.get('policy', '') or request.form.get('policy', '')
    
    # Vulnerable filter construction - simulating pwdPolicy lookup
    filter_str = f"(cn={policy_name})"
    
    try:
        # Simulate password policy entries
        policy_results = [
            {'dn': 'cn=default,ou=policies,dc=example,dc=com', 'cn': 'default', 'pwdAttribute': 'userPassword', 'pwdMinLength': '8', 'pwdMaxAge': '90', 'pwdInHistory': '5', 'objectClass': ['pwdPolicy']}
        ]
        results = mock_ldap_search('ou=policies,dc=example,dc=com', 'subtree', filter_str)
        if not results:
            results = policy_results
        return render_template_string("<pre>Password policy: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 14: Service Account Enumeration
# ============================================================================
@ldap_bp.route('/search/service', methods=['GET', 'POST'])
def ldap_search_service():
    """
    Vulnerability: LDAP injection in service account enumeration
    Test Cases (20):
    1. service=ldap)(|(cn=*
    2. service=*)(cn=*
    3. service=ldap*
    4. service=*ldap*
    5. service=ldap)(objectClass=*)
    6. service=*)((cn=*))
    7. service=ldap)(|(serviceDNSHostName=*))
    8. service=*)(|(serviceClassName=*))
    9. service=ldap)(!(cn=mysql)
   10. service=*)(!(servicePort=*)
   11. service=ldap)(cn=*)
   12. service=*)(cn=ldap
   13. service=ldap)(serviceDNSHostName=*)
   14. service=*)(serviceDNSHostName=ldap.example.com
   15. service=ldap)(objectClass=serviceConnectionPoint
   16. service=*)(objectClass=*
   17. service=ldap)(servicePort=*)
   18. service=*)(servicePort=389
   19. service=ldap)(serviceBindingInformation=*)
   20. service=*)(serviceBindingInformation=*
    """
    service_name = request.args.get('service', '') or request.form.get('service', '')
    
    # Vulnerable filter construction
    filter_str = f"(cn={service_name})"
    
    try:
        # Simulate service account entries
        service_results = [
            {'dn': 'cn=ldap,ou=services,dc=example,dc=com', 'cn': 'ldap', 'serviceDNSHostName': 'ldap.example.com', 'servicePort': '389', 'objectClass': ['serviceConnectionPoint']},
            {'dn': 'cn=mysql,ou=services,dc=example,dc=com', 'cn': 'mysql', 'serviceDNSHostName': 'db.example.com', 'servicePort': '3306', 'objectClass': ['serviceConnectionPoint']}
        ]
        results = [s for s in service_results if service_name.lower() in s.get('cn', '').lower() or '*' in service_name]
        return render_template_string("<pre>Services: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 15: Certificate Mapping Search
# ============================================================================
@ldap_bp.route('/search/cert', methods=['GET', 'POST'])
def ldap_search_cert():
    """
    Vulnerability: LDAP injection in certificate mapping search
    Test Cases (20):
    1. certsubj=admin)(|(subjectAltName=*
    2. certsubj=*)(subjectAltName=*
    3. certsubj=admin*
    4. certsubj=*admin*
    5. certsubj=admin)(objectClass=*)
    6. certsubj=*)((subjectAltName=*))
    7. certsubj=admin)(|(userCertificate=*))
    8. certsubj=*)(|(cACertificate=*))
    9. certsubj=admin)(!(userCertificate=*)
   10. certsubj=*)(!(cACertificate=*)
   11. certsubj=admin)(subjectAltName=*)
   12. certsubj=*)(subjectAltName=rfc822Name=admin@example.com
   13. certsubj=admin)(userCertificate=*)
   14. certsubj=*)(userCertificate=*
   15. certsubj=admin)(objectClass=pkiUser
   16. certsubj=*)(objectClass=*
   17. certsubj=admin)(cACertificate=*)
   18. certsubj=*)(cACertificate=*
   19. certsubj=admin)(certificateRevocationList=*)
   20. certsubj=*)(certificateRevocationList=*
    """
    cert_subject = request.args.get('certsubj', '') or request.form.get('certsubj', '')
    
    # Vulnerable filter construction
    filter_str = f"(subjectAltName={cert_subject})"
    
    try:
        # Simulate certificate mapping entries
        cert_results = [
            {'dn': 'uid=admin,ou=users,dc=example,dc=com', 'uid': 'admin', 'subjectAltName': 'rfc822Name=admin@example.com', 'userCertificate': 'MIIC...', 'objectClass': ['pkiUser']}
        ]
        results = [c for c in cert_results if cert_subject.lower() in str(c).lower() or '*' in cert_subject]
        return render_template_string("<pre>Certificate mappings: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 16: Contact Information Lookup
# ============================================================================
@ldap_bp.route('/search/contact', methods=['GET', 'POST'])
def ldap_search_contact():
    """
    Vulnerability: LDAP injection in contact information lookup
    Test Cases (20):
    1. contact=phone)(|(telephoneNumber=*
    2. contact=*)(telephoneNumber=*
    3. contact=phone*
    4. contact=*phone*
    5. contact=phone)(objectClass=*)
    6. contact=*)((telephoneNumber=*))
    7. contact=phone)(|(facsimileTelephoneNumber=*))
    8. contact=*)(|(mobile=*))
    9. contact=phone)(!(telephoneNumber=*)
   10. contact=*)(!(mobile=*)
   11. contact=phone)(telephoneNumber=*)
   12. contact=*)(telephoneNumber=+1*
   13. contact=phone)(facsimileTelephoneNumber=*)
   14. contact=*)(facsimileTelephoneNumber=*
   15. contact=phone)(objectClass=inetOrgPerson
   16. contact=*)(objectClass=*
   17. contact=phone)(mobile=*)
   18. contact=*)(mobile=+1*
   19. contact=phone)(pager=*)
   20. contact=*)(pager=*
    """
    contact_type = request.args.get('contact', '') or request.form.get('contact', '')
    
    # Vulnerable filter construction
    filter_str = f"(telephoneNumber={contact_type})"
    
    try:
        # Add phone numbers to mock users
        for user in MOCK_LDAP_DB['users']:
            user['telephoneNumber'] = f'+1-555-{user.get("uidNumber", "0000")}'
            user['mobile'] = f'+1-555-0{user.get("uidNumber", "0000")}'
        
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Contact info: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 17: Manager/Direct Report Search
# ============================================================================
@ldap_bp.route('/search/manager', methods=['GET', 'POST'])
def ldap_search_manager():
    """
    Vulnerability: LDAP injection in manager/direct report search
    Test Cases (20):
    1. manager=admin)(|(manager=*
    2. manager=*)(manager=*
    3. manager=admin*
    4. manager=*admin*
    5. manager=admin)(objectClass=*)
    6. manager=*)((manager=*))
    7. manager=admin)(|(directReports=*))
    8. manager=*)(|(seeAlso=*))
    9. manager=admin)(!(manager=*)
   10. manager=*)(!(directReports=*)
   11. manager=admin)(manager=*)
   12. manager=*)(manager=uid=admin*
   13. manager=admin)(directReports=*)
   14. manager=*)(directReports=uid=*
   15. manager=admin)(objectClass=inetOrgPerson
   16. manager=*)(objectClass=*
   17. manager=admin)(seeAlso=*)
   18. manager=*)(seeAlso=*
   19. manager=admin)(owned=*)
   20. manager=*)(owned=*
    """
    manager_uid = request.args.get('manager', '') or request.form.get('manager', '')
    
    # Vulnerable filter construction
    filter_str = f"(manager={manager_uid})"
    
    try:
        # Add manager attribute to mock users
        for user in MOCK_LDAP_DB['users']:
            if user.get('uid') in ['john', 'jane']:
                user['manager'] = 'uid=admin,ou=users,dc=example,dc=com'
            elif user.get('uid') == 'bob':
                user['manager'] = 'uid=john,ou=users,dc=example,dc=com'
        
        results = mock_ldap_search('ou=users,dc=example,dc=com', 'subtree', filter_str)
        return render_template_string("<pre>Direct reports: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 18: Room/Location Search
# ============================================================================
@ldap_bp.route('/search/room', methods=['GET', 'POST'])
def ldap_search_room():
    """
    Vulnerability: LDAP injection in room/location search
    Test Cases (20):
    1. room=101)(|(roomNumber=*
    2. room=*)(roomNumber=*
    3. room=1*
    4. room=*01*
    5. room=101)(objectClass=*)
    6. room=*)((roomNumber=*))
    7. room=101)(|(building=*))
    8. room=*)(|(floor=*))
    9. room=101)(!(roomNumber=102)
   10. room=*)(!(building=Main)
   11. room=101)(roomNumber=*)
   12. room=*)(roomNumber=1*
   13. room=101)(building=*)
   14. room=*)(building=Main
   15. room=101)(objectClass=room
   16. room=*)(objectClass=*
   17. room=101)(floor=*)
   18. room=*)(floor=1
   19. room=101)(capacity=*)
   20. room=*)(capacity=*
    """
    room_number = request.args.get('room', '') or request.form.get('room', '')
    
    # Vulnerable filter construction
    filter_str = f"(roomNumber={room_number})"
    
    try:
        # Simulate room entries
        room_results = [
            {'dn': 'cn=Room101,ou=rooms,dc=example,dc=com', 'cn': 'Room101', 'roomNumber': '101', 'building': 'Main', 'floor': '1', 'capacity': '10', 'objectClass': ['room']},
            {'dn': 'cn=Room102,ou=rooms,dc=example,dc=com', 'cn': 'Room102', 'roomNumber': '102', 'building': 'Main', 'floor': '1', 'capacity': '20', 'objectClass': ['room']}
        ]
        results = [r for r in room_results if room_number.lower() in str(r).lower() or '*' in room_number]
        return render_template_string("<pre>Rooms: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 19: Application Role Search
# ============================================================================
@ldap_bp.route('/search/role', methods=['GET', 'POST'])
def ldap_search_role():
    """
    Vulnerability: LDAP injection in application role search
    Test Cases (20):
    1. role=admin)(|(roleOccupant=*
    2. role=*)(roleOccupant=*
    3. role=admin*
    4. role=*admin*
    5. role=admin)(objectClass=*)
    6. role=*)((roleOccupant=*))
    7. role=admin)(|(associatedDomain=*))
    8. role=*)(|(associatedName=*))
    9. role=admin)(!(roleOccupant=*)
   10. role=*)(!(associatedDomain=*)
   11. role=admin)(roleOccupant=*)
   12. role=*)(roleOccupant=uid=admin*
   13. role=admin)(associatedDomain=*)
   14. role=*)(associatedDomain=example.com
   15. role=admin)(objectClass=applicationRole
   16. role=*)(objectClass=*
   17. role=admin)(associatedName=*)
   18. role=*)(associatedName=*
   19. role=admin)(ref=*)
   20. role=*)(ref=*
    """
    role_name = request.args.get('role', '') or request.form.get('role', '')
    
    # Vulnerable filter construction
    filter_str = f"(cn={role_name})"
    
    try:
        # Simulate application role entries
        role_results = [
            {'dn': 'cn=admin,ou=roles,dc=example,dc=com', 'cn': 'admin', 'roleOccupant': 'uid=admin,ou=users,dc=example,dc=com', 'associatedDomain': 'example.com', 'objectClass': ['applicationRole']},
            {'dn': 'cn=user,ou=roles,dc=example,dc=com', 'cn': 'user', 'roleOccupant': 'uid=bob,ou=users,dc=example,dc=com', 'associatedDomain': 'example.com', 'objectClass': ['applicationRole']}
        ]
        results = [r for r in role_results if role_name.lower() in str(r).lower() or '*' in role_name]
        return render_template_string("<pre>Roles: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))

# ============================================================================
# VULNERABILITY 20: Schema Attribute Search
# ============================================================================
@ldap_bp.route('/search/schema', methods=['GET', 'POST'])
def ldap_search_schema():
    """
    Vulnerability: LDAP injection in schema attribute search
    Test Cases (20):
    1. attr=uid)(|(attributeTypes=*
    2. attr=*)(attributeTypes=*
    3. attr=uid*
    4. attr=*uid*
    5. attr=uid)(objectClass=*)
    6. attr=*)((attributeTypes=*))
    7. attr=uid)(|(objectClasses=*))
    8. attr=*)(|(matchingRules=*))
    9. attr=uid)(!(attributeTypes=*)
   10. attr=*)(!(objectClasses=*)
   11. attr=uid)(attributeTypes=*)
   12. attr=*)(attributeTypes=(2.5.4.0
   13. attr=uid)(objectClasses=*)
   14. attr=*)(objectClasses=inetOrgPerson
   15. attr=uid)(objectClass=subschema
   16. attr=*)(objectClass=*
   17. attr=uid)(matchingRules=*)
   18. attr=*)(matchingRules=*
   19. attr=uid)(dITContentRules=*)
   20. attr=*)(dITContentRules=*
    """
    attribute_name = request.args.get('attr', '') or request.form.get('attr', '')
    
    # Vulnerable filter construction
    filter_str = f"(attributeTypes={attribute_name})"
    
    try:
        # Simulate schema entries
        schema_results = [
            {'dn': 'cn=schema', 'cn': 'schema', 'attributeTypes': '(2.5.4.0 NAME \'uid\' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15)', 'objectClasses': '(2.5.6.6 NAME \'person\' SUP top STRUCTURAL MUST (sn $ cn) MAY (userPassword $ telephoneNumber $ seeAlso $ description))', 'objectClass': ['subschema']}
        ]
        results = [s for s in schema_results if attribute_name.lower() in str(s).lower() or '*' in attribute_name]
        return render_template_string("<pre>Schema: {{ results }}</pre>", results=str(results))
    except Exception as e:
        return render_template_string("<pre>Error: {{ error }}</pre>", error=str(e))
