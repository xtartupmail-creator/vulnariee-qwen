from models import db, User, Post, Comment, Session, APIKey, FileUpload, AuditLog, Product, Order, OrderItem
from datetime import datetime, timedelta
import secrets
import random

def init_database(app):
    """Initialize the database with sample data for testing."""
    
    with app.app_context():
        db.create_all()
        
        # Check if data already exists
        if User.query.first():
            print("Database already initialized.")
            return
        
        # Create users with different roles
        users_data = [
            {'username': 'admin', 'email': 'admin@example.com', 'password': 'admin123', 'role': 'admin'},
            {'username': 'superadmin', 'email': 'super@example.com', 'password': 'super123', 'role': 'superadmin'},
            {'username': 'user1', 'email': 'user1@example.com', 'password': 'pass1', 'role': 'user'},
            {'username': 'user2', 'email': 'user2@example.com', 'password': 'pass2', 'role': 'user'},
            {'username': 'testuser', 'email': 'test@example.com', 'password': 'test', 'role': 'user'},
            {'username': 'moderator', 'email': 'mod@example.com', 'password': 'mod123', 'role': 'moderator'},
        ]
        
        users = {}
        for user_data in users_data:
            user = User(
                username=user_data['username'],
                email=user_data['email'],
                role=user_data['role']
            )
            user.set_password(user_data['password'])
            db.session.add(user)
            users[user_data['username']] = user
        
        db.session.commit()
        print(f"Created {len(users)} users")
        
        # Create sample posts
        posts_data = [
            {'title': 'Welcome to Our Platform', 'content': 'This is the first post on our platform. We hope you enjoy your stay!', 'author': 'admin', 'published': True},
            {'title': 'Security Best Practices', 'content': 'Learn about security best practices for web applications...', 'author': 'admin', 'published': True},
            {'title': 'New Features Coming Soon', 'content': 'We are working on exciting new features...', 'author': 'moderator', 'published': True},
            {'title': 'Draft Post', 'content': 'This is a draft post that is not yet published.', 'author': 'user1', 'published': False},
            {'title': 'Community Guidelines', 'content': 'Please follow these guidelines when posting...', 'author': 'moderator', 'published': True},
        ]
        
        posts = {}
        for post_data in posts_data:
            post = Post(
                title=post_data['title'],
                content=post_data['content'],
                author_id=users[post_data['author']].id,
                is_published=post_data['published'],
                view_count=random.randint(0, 1000)
            )
            db.session.add(post)
            posts[post_data['title']] = post
        
        db.session.commit()
        print(f"Created {len(posts)} posts")
        
        # Create sample comments
        comments_data = [
            {'content': 'Great post! Very informative.', 'author': 'user1', 'post': 'Welcome to Our Platform', 'approved': True},
            {'content': 'Thanks for sharing this information.', 'author': 'user2', 'post': 'Security Best Practices', 'approved': True},
            {'content': 'Looking forward to the new features!', 'author': 'user1', 'post': 'New Features Coming Soon', 'approved': True},
            {'content': 'This is a spam comment.', 'author': 'testuser', 'post': 'Welcome to Our Platform', 'approved': False},
        ]
        
        for comment_data in comments_data:
            comment = Comment(
                content=comment_data['content'],
                author_id=users[comment_data['author']].id,
                post_id=posts[comment_data['post']].id,
                is_approved=comment_data['approved']
            )
            db.session.add(comment)
        
        db.session.commit()
        print("Created sample comments")
        
        # Create sample sessions
        for user in users.values():
            session = Session(
                user_id=user.id,
                session_token=secrets.token_hex(32),
                ip_address='127.0.0.1',
                user_agent='Mozilla/5.0 (Test Browser)',
                expires_at=datetime.utcnow() + timedelta(hours=24)
            )
            db.session.add(session)
        
        db.session.commit()
        print("Created sample sessions")
        
        # Create API keys
        api_keys_data = [
            {'name': 'Development Key', 'owner': 'admin', 'permissions': 'read,write,delete', 'expires_days': 365},
            {'name': 'Read-Only Key', 'owner': 'user1', 'permissions': 'read', 'expires_days': 30},
            {'name': 'Full Access Key', 'owner': 'superadmin', 'permissions': 'read,write,delete,admin', 'expires_days': 730},
        ]
        
        for key_data in api_keys_data:
            api_key = APIKey(
                key=secrets.token_hex(32),
                name=key_data['name'],
                owner_id=users[key_data['owner']].id,
                permissions=key_data['permissions'],
                expires_at=datetime.utcnow() + timedelta(days=key_data['expires_days'])
            )
            db.session.add(api_key)
        
        db.session.commit()
        print("Created API keys")
        
        # Create sample products
        products_data = [
            {'name': 'Widget A', 'description': 'A high-quality widget', 'price': 29.99, 'stock': 100, 'category': 'Widgets'},
            {'name': 'Widget B', 'description': 'Premium widget with extra features', 'price': 49.99, 'stock': 50, 'category': 'Widgets'},
            {'name': 'Gadget X', 'description': 'Latest gadget technology', 'price': 99.99, 'stock': 25, 'category': 'Gadgets'},
            {'name': 'Gadget Y', 'description': 'Budget-friendly gadget', 'price': 39.99, 'stock': 75, 'category': 'Gadgets'},
            {'name': 'Tool Pro', 'description': 'Professional grade tool', 'price': 149.99, 'stock': 10, 'category': 'Tools'},
        ]
        
        for product_data in products_data:
            product = Product(**product_data)
            db.session.add(product)
        
        db.session.commit()
        print("Created sample products")
        
        # Create audit logs
        audit_actions = ['login', 'logout', 'create_post', 'update_post', 'delete_post', 'create_user', 'update_user']
        for i in range(50):
            log = AuditLog(
                user_id=random.choice(list(users.values())).id,
                action=random.choice(audit_actions),
                resource=random.choice(['post', 'user', 'comment', 'product']),
                resource_id=random.randint(1, 10),
                ip_address=f'192.168.1.{random.randint(1, 254)}',
                user_agent='Mozilla/5.0 (Test Browser)',
                details=f'Sample audit log entry {i+1}'
            )
            db.session.add(log)
        
        db.session.commit()
        print("Created audit logs")
        
        print("\n=== Database Initialization Complete ===")
        print("\nSample Users:")
        for username, user in users.items():
            print(f"  - {username} ({user.role}): password = '{username}123' or check README")
        print("\n========================================\n")
