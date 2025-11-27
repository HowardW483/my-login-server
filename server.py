from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import hashlib
import secrets
import os

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///auth.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class License(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token = db.Column(db.String(64), unique=True, nullable=False)
    ip_address = db.Column(db.String(45))
    machine_code = db.Column(db.String(64))
    total_uses = db.Column(db.Integer, default=0)
    used_uses = db.Column(db.Integer, default=0)
    expires_at = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_used = db.Column(db.DateTime)


class TrialRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    used_at = db.Column(db.DateTime, default=datetime.utcnow)


class SelfDestruct(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    is_activated = db.Column(db.Boolean, default=False)
    activation_time = db.Column(db.DateTime)
    message = db.Column(db.String(200))


@app.route('/api/check_trial', methods=['POST'])
def check_trial():
    ip_address = request.remote_addr

    trial_record = TrialRecord.query.filter_by(ip_address=ip_address).first()
    if trial_record:
        return jsonify({'success': False, 'message': '该IP地址已试用过'})

    new_trial = TrialRecord(ip_address=ip_address)
    db.session.add(new_trial)
    db.session.commit()

    return jsonify({
        'success': True,
        'message': '试用授权通过',
        'trial_minutes': 5,
        'expires_at': (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    })


@app.route('/api/validate_license', methods=['POST'])
def validate_license():
    data = request.json
    token = data.get('token')
    ip_address = request.remote_addr
    machine_code = data.get('machine_code', '')

    if not token:
        return jsonify({'success': False, 'message': '无效的授权令牌'})

    license_record = License.query.filter_by(token=token, is_active=True).first()
    if not license_record:
        return jsonify({'success': False, 'message': '授权无效或已过期'})

    if license_record.expires_at < datetime.utcnow():
        return jsonify({'success': False, 'message': '授权已过期'})

    if license_record.used_uses >= license_record.total_uses:
        return jsonify({'success': False, 'message': '使用次数已用完'})

    destruct = SelfDestruct.query.filter_by(is_activated=True).first()
    if destruct:
        return jsonify({'success': False, 'message': '软件已被远程禁用'})

    license_record.used_uses += 1
    license_record.last_used = datetime.utcnow()
    db.session.commit()

    return jsonify({
        'success': True,
        'remaining_uses': license_record.total_uses - license_record.used_uses,
        'expires_at': license_record.expires_at.isoformat()
    })


@app.route('/api/admin/create_user', methods=['POST'])
def admin_create_user():
    admin_key = request.headers.get('X-Admin-Key')
    if admin_key != os.environ.get('ADMIN_KEY', 'default_admin_key'):
        return jsonify({'success': False, 'message': '无权限'})

    data = request.json
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'success': False, 'message': '用户名和密码不能为空'})

    existing_user = User.query.filter_by(username=username).first()
    if existing_user:
        return jsonify({'success': False, 'message': '用户已存在'})

    password_hash = hashlib.sha256(password.encode()).hexdigest()
    new_user = User(username=username, password_hash=password_hash)
    db.session.add(new_user)
    db.session.commit()

    return jsonify({'success': True, 'message': '用户创建成功'})


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=5000)