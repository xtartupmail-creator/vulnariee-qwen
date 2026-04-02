from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, g
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from models import db, User, Post, Comment, Session, APIKey, FileUpload, AuditLog, Product, Order
from config import Config
from datetime import datetime, timedelta
import secrets

# Import vulnerability blueprints
from vulnerabilities.sqli import sqli_bp
from vulnerabilities.nosqli import nosqli_bp
from vulnerabilities.xss import xss_bp
from vulnerabilities.cmdi import cmdi_bp
from vulnerabilities.ldapi import ldap_bp
from vulnerabilities.xpathi import xpath_bp

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    
    # Initialize extensions
    db.init_app(app)
    Config.init_app(app)
    
    # Register vulnerability blueprints
    app.register_blueprint(sqli_bp)
    app.register_blueprint(nosqli_bp)
    app.register_blueprint(xss_bp)
    app.register_blueprint(cmdi_bp)
    app.register_blueprint(ldap_bp)
    app.register_blueprint(xpath_bp)
    
    # Initialize Flask-Login
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login'
    
    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))
    
    # Request context processor to make current_user available in templates
    @app.context_processor
    def inject_user():
        return dict(current_user=current_user if hasattr(g, 'user') else None)
    
    # Routes
    @app.route('/')
    def index():
        return render_template('index.html')
    
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            
            user = User.query.filter_by(username=username).first()
            
            if user and user.check_password(password):
                if not user.is_active:
                    flash('Account is deactivated', 'error')
                    return render_template('auth/login.html')
                
                login_user(user)
                user.last_login = datetime.utcnow()
                db.session.commit()
                
                # Create session
                new_session = Session(
                    user_id=user.id,
                    session_token=secrets.token_hex(32),
                    ip_address=request.remote_addr,
                    user_agent=request.headers.get('User-Agent'),
                    expires_at=datetime.utcnow() + timedelta(hours=24)
                )
                db.session.add(new_session)
                db.session.commit()
                
                flash('Login successful!', 'success')
                next_page = request.args.get('next')
                return redirect(next_page or url_for('dashboard'))
            else:
                flash('Invalid username or password', 'error')
        
        return render_template('auth/login.html')
    
    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        flash('You have been logged out', 'success')
        return redirect(url_for('index'))
    
    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            username = request.form.get('username')
            email = request.form.get('email')
            password = request.form.get('password')
            confirm_password = request.form.get('confirm_password')
            
            # Basic validation (intentionally weak)
            if len(password) < Config.PASSWORD_MIN_LENGTH:
                flash(f'Password must be at least {Config.PASSWORD_MIN_LENGTH} characters', 'error')
                return render_template('auth/register.html')
            
            if password != confirm_password:
                flash('Passwords do not match', 'error')
                return render_template('auth/register.html')
            
            if User.query.filter_by(username=username).first():
                flash('Username already exists', 'error')
                return render_template('auth/register.html')
            
            if User.query.filter_by(email=email).first():
                flash('Email already registered', 'error')
                return render_template('auth/register.html')
            
            user = User(username=username, email=email, role='user')
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        
        return render_template('auth/register.html')
    
    @app.route('/dashboard')
    @login_required
    def dashboard():
        posts = Post.query.filter_by(author_id=current_user.id).all()
        return render_template('dashboard.html', posts=posts)
    
    @app.route('/posts')
    def posts():
        all_posts = Post.query.filter_by(is_published=True).order_by(Post.created_at.desc()).all()
        return render_template('posts/index.html', posts=all_posts)
    
    @app.route('/post/<int:post_id>')
    def view_post(post_id):
        post = Post.query.get_or_404(post_id)
        post.view_count += 1
        db.session.commit()
        
        comments = Comment.query.filter_by(post_id=post_id, is_approved=True).all()
        return render_template('posts/view.html', post=post, comments=comments)
    
    @app.route('/products')
    def products():
        all_products = Product.query.all()
        return render_template('products/index.html', products=all_products)
    
    @app.route('/api/docs')
    def api_docs():
        return render_template('api/docs.html')
    
    # Error handlers
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template('errors/404.html'), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template('errors/500.html'), 500
    
    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5000)
