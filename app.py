from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from cryptography.fernet import Fernet
import jwt
import datetime

app = Flask(__name__)

SECRET_KEY = "secret123"

FERNET_KEY = Fernet.generate_key()
cipher = Fernet(FERNET_KEY)

users = []


@app.route('/register', methods=['POST'])
def register():
    data = request.json

    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'user')

    if username is None or password is None:
        return jsonify({"message": "Champs manquants"}), 400

    hashed_password = generate_password_hash(password)

    new_user = {
        "username": username,
        "password": hashed_password,
        "role": role
    }

    users.append(new_user)

    response = {"message": "Utilisateur créé"}
    return jsonify(response), 201


@app.route('/login', methods=['POST'])
def login():
    data = request.json

    username = data.get('username')
    password = data.get('password')

    if username is None or password is None:
        return jsonify({"message": "Informations manquantes"}), 400

    for user in users:
        current_username = user.get('username')

        if current_username == username:
            stored_password = user.get('password')
            password_valid = check_password_hash(stored_password, password)

            if password_valid:
                expiration_time = datetime.datetime.utcnow() + datetime.timedelta(minutes=10)

                payload = {
                    "username": user.get('username'),
                    "role": user.get('role'),
                    "exp": expiration_time
                }

                token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")

                return jsonify({"token": token})

    return jsonify({"message": "Identifiants incorrects"}), 401


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')

        if token is None or token == "":
            return jsonify({"message": "Token manquant"}), 403

        try:
            decoded_token = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"message": "Token expiré"}), 403
        except jwt.InvalidTokenError:
            return jsonify({"message": "Token invalide"}), 403

        return f(decoded_token, *args, **kwargs)

    return decorated


def role_required(role):
    def decorator(f):
        @wraps(f)
        def wrapper(decoded, *args, **kwargs):
            user_role = decoded.get('role')

            if user_role != role:
                return jsonify({"message": "Accès refusé"}), 403

            return f(decoded, *args, **kwargs)

        return wrapper
    return decorator


@app.route('/profile', methods=['GET'])
@token_required
def profile(decoded):
    username = decoded.get('username')
    role = decoded.get('role')

    result = {
        "user": username,
        "role": role
    }

    return jsonify(result)


@app.route('/admin', methods=['GET'])
@token_required
@role_required("admin")
def admin(decoded):
    message = "Bienvenue Admin"
    return jsonify({"message": message})


@app.route('/vote', methods=['POST'])
@token_required
def vote(decoded):
    data = request.json

    vote_value = data.get('vote')

    if vote_value is None:
        return jsonify({"message": "Vote manquant"}), 400

    vote_bytes = vote_value.encode()
    encrypted_vote = cipher.encrypt(vote_bytes)
    encrypted_string = encrypted_vote.decode()

    response = {
        "vote_chiffre": encrypted_string
    }

    return jsonify(response)


if __name__ == '__main__':
    app.run(debug=True)