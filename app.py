from flask import Flask, request, jsonify
from flask_cors import CORS
from pymongo import MongoClient
import bcrypt
from datetime import datetime

app = Flask(__name__)
CORS(app)

client = MongoClient("mongodb://localhost:27017/")
db = client["securex"]
users_col = db["users"]
logs_col = db["logs"]

# -------- Register User --------
@app.route("/register", methods=["POST"])
def register():
    data = request.json
    username = data["username"]
    password = data["password"]
    role = data.get("role", "user")

    if users_col.find_one({"username": username}):
        return jsonify({"error": "User already exists"}), 400

    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    users_col.insert_one({
        "username": username,
        "password": hashed,
        "role": role
    })
    return jsonify({"message": "User registered successfully"})


# -------- Login User --------
@app.route("/login", methods=["POST"])
def login():
    data = request.json
    username = data["username"]
    password = data["password"]

    user = users_col.find_one({"username": username})
    if not user:
        return jsonify({"error": "User not found"}), 404

    if bcrypt.checkpw(password.encode('utf-8'), user["password"]):
        return jsonify({"message": "Login successful", "role": user["role"]})
    else:
        return jsonify({"error": "Incorrect password"}), 401


# -------- Update User Role --------
@app.route("/update-role", methods=["POST"])
def update_role():
    data = request.json
    username = data["username"]
    new_role = data["role"]

    result = users_col.update_one(
        {"username": username},
        {"$set": {"role": new_role}}
    )
    if result.matched_count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"message": f"{username}'s role updated to {new_role}"})


# -------- Delete User --------
@app.route("/delete-user", methods=["POST"])
def delete_user():
    data = request.json
    username = data["username"]

    result = users_col.delete_one({"username": username})
    if result.deleted_count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"message": f"User {username} deleted"})


# -------- Add Secure Log / Alert --------
@app.route("/add-log", methods=["POST"])
def add_log():
    data = request.json
    log = {
        "timestamp": datetime.utcnow().isoformat(),
        "user": data.get("user", "unknown"),
        "action": data.get("action", "N/A"),
        "status": data.get("status", "SUCCESS")
    }
    logs_col.insert_one(log)
    return jsonify({"message": "Log added"})


# -------- Get All Logs --------
@app.route("/logs", methods=["GET"])
def get_logs():
    logs = list(logs_col.find({}, {"_id": 0}))
    return jsonify(logs)


if __name__ == "__main__":
    app.run(debug=True)