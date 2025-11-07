from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash   # <<-- ADDED
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity


app = Flask(__name__)
app.config['SECRET_KEY'] = 'mysecret'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///saas.db'
app.config['JWT_SECRET_KEY'] = 'jwt-secret-key'  # change this to a random strong string
jwt = JWTManager(app)


db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# --- Database Models ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True)
    password = db.Column(db.String(200))   # increased length to be safe for hash
    role = db.Column(db.String(20))  # admin/user

class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.String(200))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- Routes ---
@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = generate_password_hash(request.form["password"], method='pbkdf2:sha256')
        role = request.form.get("role", "user")
        user = User(username=username, password=password, role=role)
        db.session.add(user)
        db.session.commit()
        flash("✅ User registered securely!")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()   # find by username only
        # verify hash
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for("admin" if user.role == "admin" else "dashboard"))
        flash("❌ Invalid credentials!")
    return render_template("login.html")
    
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity

app.config['JWT_SECRET_KEY'] = 'jwt-secret-key'
jwt = JWTManager(app)


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    user = User.query.filter_by(username=username).first()
    if user and check_password_hash(user.password, password):
        access_token = create_access_token(identity=user.username, additional_claims={'role': user.role})
        return {"access_token": access_token}, 200
    return {"error": "Invalid credentials"}, 401



@app.route("/api/tasks", methods=["GET"])
@jwt_required()
def api_tasks():
    current_username = get_jwt_identity()
    user = User.query.filter_by(username=current_username).first()
    tasks = Task.query.filter_by(user_id=user.id).all()
    return {"tasks": [t.content for t in tasks]}


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    if request.method == "POST":
        content = request.form["content"]
        new_task = Task(content=content, user_id=current_user.id)
        db.session.add(new_task)
        db.session.commit()

    tasks = Task.query.filter_by(user_id=current_user.id).all()
    return render_template("dashboard.html", tasks=tasks, user=current_user)

@app.route("/admin")
@login_required
def admin():
    if current_user.role != "admin":
        flash("Access denied!")
        return redirect(url_for("dashboard"))

    users = User.query.all()
    tasks = Task.query.all()
    return render_template("admin.html", users=users, tasks=tasks)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# --- Optional one-time migration helper ---
def rehash_plaintext_passwords():
    """
    Run this once (from Python REPL with app context) if you already have users
    stored with plaintext passwords. This will hash passwords that are not already hashed.
    A simple heuristic is used: werkzeug generate_password_hash produces strings that
    start with 'pbkdf2:' (for method pbkdf2:sha256) — adjust if you used a different hasher.
    """
    with app.app_context():
        users = User.query.all()
        updated = 0
        for u in users:
            pw = u.password or ""
            if not pw.startswith("pbkdf2:"):
                # assume plaintext -> hash it
                u.password = generate_password_hash(pw, method='sha256')
                db.session.add(u)
                updated += 1
        if updated:
            db.session.commit()
        print(f"Rehashed {updated} users (if any).")

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(
        debug=True,
        host="0.0.0.0",
        port=5000,
        ssl_context=("cert.pem", "key.pem")   # <<-- added
    )


