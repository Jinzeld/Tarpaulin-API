from flask import Flask, request, jsonify, send_file
from google.cloud import datastore, storage
import requests
from jose import jwt
from urllib.request import urlopen
import json
import io

app = Flask(__name__)
ds_client = datastore.Client()
gcs_client = storage.Client()

# ---- CONFIG ----
AUTH0_DOMAIN = 'YOUR_AUTH0_DOMAIN.us.auth0.com'
CLIENT_ID = 'YOUR_CLIENT_ID'
CLIENT_SECRET = 'YOUR_CLIENT_SECRET'
AUDIENCE = 'YOUR_AUDIENCE'
ALGORITHMS = ['RS256']
BUCKET_NAME = 'YOUR_BUCKET_NAME'
PAGE_SIZE = 3

# ---- JWT HELPER ----
def verify_jwt(req):
    auth_header = req.headers.get('Authorization', None)
    if not auth_header:
        return None
    parts = auth_header.split()
    if parts[0].lower() != 'bearer' or len(parts) != 2:
        return None
    token = parts[1]
    try:
        jsonurl = urlopen(f'https://{AUTH0_DOMAIN}/.well-known/jwks.json')
        jwks = json.loads(jsonurl.read())
        unverified_header = jwt.get_unverified_header(token)
        rsa_key = {}
        for key in jwks['keys']:
            if key['kid'] == unverified_header['kid']:
                rsa_key = {
                    'kty': key['kty'], 'kid': key['kid'],
                    'use': key['use'], 'n': key['n'], 'e': key['e']
                }
        if rsa_key:
            for aud in [AUDIENCE, CLIENT_ID]:
                try:
                    payload = jwt.decode(
                        token, rsa_key,
                        algorithms=ALGORITHMS,
                        audience=aud,
                        issuer=f'https://{AUTH0_DOMAIN}/'
                    )
                    return payload
                except Exception:
                    continue
    except Exception:
        return None
    return None

def get_user_by_sub(sub):
    query = ds_client.query(kind='users')
    query.add_filter('sub', '=', sub)
    results = list(query.fetch(limit=1))
    return results[0] if results else None

# ---- 1: User Login ----
@app.route('/users/login', methods=['POST'])
def login():
    body = request.get_json()
    if not body or 'username' not in body or 'password' not in body:
        return jsonify({'Error': 'Missing username or password'}), 400

    payload = {
        'grant_type': 'password',
        'username': body['username'],
        'password': body['password'],
        'client_id': CLIENT_ID,
        'client_secret': CLIENT_SECRET,
        'audience': AUDIENCE,
        'scope': 'openid profile email'
    }
    res = requests.post(f'https://{AUTH0_DOMAIN}/oauth/token', json=payload)
    data = res.json()
    if 'id_token' not in data:
        return jsonify({'Error': 'Invalid credentials'}), 401
    return jsonify({
        'token': data['id_token']
    }), 200

# ---- 2: Get All Users (admin only) ----
@app.route('/users', methods=['GET'])
def get_all_users():
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401
    user = get_user_by_sub(payload['sub'])
    if not user or user['role'] != 'admin':
        return jsonify({'Error': 'Forbidden'}), 403

    query = ds_client.query(kind='users')
    users = list(query.fetch())
    result = []
    for u in users:
        result.append({
            'id': u.key.id,
            'role': u['role'],
            'sub': u['sub']
        })
    return jsonify(result), 200

# ---- 3: Get a User ----
@app.route('/users/<int:user_id>', methods=['GET'])
def get_user(user_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('users', user_id)
    user = ds_client.get(key)
    if not user:
        return jsonify({'Error': 'Forbidden'}), 403

    requester = get_user_by_sub(payload['sub'])
    is_admin = requester and requester['role'] == 'admin'
    is_self = user['sub'] == payload['sub']

    if not is_admin and not is_self:
        return jsonify({'Error': 'Forbidden'}), 403

    result = {
        'id': user.key.id,
        'role': user['role'],
        'sub': user['sub'],
        'self': f"https://{request.host}/users/{user_id}"
    }

    # Add avatar URL if it exists
    if user.get('avatar_url'):
        result['avatar_url'] = f"https://{request.host}/users/{user_id}/avatar"

    # Add courses for instructors and students
    if user['role'] == 'instructor':
        query = ds_client.query(kind='courses')
        query.add_filter('instructor_id', '=', user_id)
        courses = list(query.fetch())
        result['courses'] = [f"https://{request.host}/courses/{c.key.id}" for c in courses]
    elif user['role'] == 'student':
        query = ds_client.query(kind='enrollments')
        query.add_filter('student_id', '=', user_id)
        enrollments = list(query.fetch())
        result['courses'] = [f"https://{request.host}/courses/{e['course_id']}" for e in enrollments]

    return jsonify(result), 200

# ---- 4: Create/Update Avatar ----
@app.route('/users/<int:user_id>/avatar', methods=['POST'])
def upload_avatar(user_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('users', user_id)
    user = ds_client.get(key)
    if not user or user['sub'] != payload['sub']:
        return jsonify({'Error': 'Forbidden'}), 403

    if 'file' not in request.files:
        return jsonify({'Error': 'No file provided'}), 400

    file = request.files['file']
    bucket = gcs_client.bucket(BUCKET_NAME)
    blob = bucket.blob(f"avatars/{user_id}")
    blob.upload_from_file(file, content_type=file.content_type)

    # Mark that user has an avatar
    user['avatar_url'] = True
    ds_client.put(user)

    return jsonify({
        'avatar_url': f"https://{request.host}/users/{user_id}/avatar"
    }), 200

# ---- 5: Get Avatar ----
@app.route('/users/<int:user_id>/avatar', methods=['GET'])
def get_avatar(user_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('users', user_id)
    user = ds_client.get(key)
    if not user or user['sub'] != payload['sub']:
        return jsonify({'Error': 'Forbidden'}), 403

    bucket = gcs_client.bucket(BUCKET_NAME)
    blob = bucket.blob(f"avatars/{user_id}")
    if not blob.exists():
        return jsonify({'Error': 'Not found'}), 404

    file_data = blob.download_as_bytes()
    return send_file(io.BytesIO(file_data), mimetype='image/png')

# ---- 6: Delete Avatar ----
@app.route('/users/<int:user_id>/avatar', methods=['DELETE'])
def delete_avatar(user_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('users', user_id)
    user = ds_client.get(key)
    if not user or user['sub'] != payload['sub']:
        return jsonify({'Error': 'Forbidden'}), 403

    bucket = gcs_client.bucket(BUCKET_NAME)
    blob = bucket.blob(f"avatars/{user_id}")
    if not blob.exists():
        return jsonify({'Error': 'Not found'}), 404

    blob.delete()
    user['avatar_url'] = None
    ds_client.put(user)
    return '', 204

# ---- 7: Create Course (admin only) ----
@app.route('/courses', methods=['POST'])
def create_course():
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401
    requester = get_user_by_sub(payload['sub'])
    if not requester or requester['role'] != 'admin':
        return jsonify({'Error': 'Forbidden'}), 403

    body = request.get_json()
    required = ['subject', 'number', 'title', 'term', 'instructor_id']
    if not body or not all(k in body for k in required):
        return jsonify({'Error': 'The request body is invalid'}), 400

    key = ds_client.key('courses')
    entity = datastore.Entity(key=key)
    entity.update({
        'subject': body['subject'],
        'number': body['number'],
        'title': body['title'],
        'term': body['term'],
        'instructor_id': body['instructor_id']
    })
    ds_client.put(entity)

    result = dict(entity)
    result['id'] = entity.key.id
    result['self'] = f"https://{request.host}/courses/{entity.key.id}"
    return jsonify(result), 201

# ---- 8: Get All Courses (paginated) ----
@app.route('/courses', methods=['GET'])
def get_all_courses():
    offset = int(request.args.get('offset', 0))
    query = ds_client.query(kind='courses')
    query.order = ['subject']
    courses = list(query.fetch(limit=PAGE_SIZE, offset=offset))

    result = []
    for c in courses:
        item = dict(c)
        item['id'] = c.key.id
        item['self'] = f"https://{request.host}/courses/{c.key.id}"
        result.append(item)

    response = {'courses': result}
    if len(courses) == PAGE_SIZE:
        response['next'] = f"https://{request.host}/courses?offset={offset + PAGE_SIZE}"

    return jsonify(response), 200

# ---- 9: Get a Course ----
@app.route('/courses/<int:course_id>', methods=['GET'])
def get_course(course_id):
    key = ds_client.key('courses', course_id)
    course = ds_client.get(key)
    if not course:
        return jsonify({'Error': 'Not found'}), 404

    result = dict(course)
    result['id'] = course.key.id
    result['self'] = f"https://{request.host}/courses/{course_id}"
    return jsonify(result), 200

# ---- 10: Update a Course (admin only) ----
@app.route('/courses/<int:course_id>', methods=['PATCH'])
def update_course(course_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401
    requester = get_user_by_sub(payload['sub'])
    if not requester or requester['role'] != 'admin':
        return jsonify({'Error': 'Forbidden'}), 403

    key = ds_client.key('courses', course_id)
    course = ds_client.get(key)
    if not course:
        return jsonify({'Error': 'Not found'}), 404

    body = request.get_json()
    for field in ['subject', 'number', 'title', 'term', 'instructor_id']:
        if field in body:
            course[field] = body[field]
    ds_client.put(course)

    result = dict(course)
    result['id'] = course.key.id
    result['self'] = f"https://{request.host}/courses/{course_id}"
    return jsonify(result), 200

# ---- 11: Delete a Course (admin only) ----
@app.route('/courses/<int:course_id>', methods=['DELETE'])
def delete_course(course_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401
    requester = get_user_by_sub(payload['sub'])
    if not requester or requester['role'] != 'admin':
        return jsonify({'Error': 'Forbidden'}), 403

    key = ds_client.key('courses', course_id)
    course = ds_client.get(key)
    if not course:
        return jsonify({'Error': 'Not found'}), 404

    # Delete all enrollments for this course
    query = ds_client.query(kind='enrollments')
    query.add_filter('course_id', '=', course_id)
    enrollments = list(query.fetch())
    for e in enrollments:
        ds_client.delete(e.key)

    ds_client.delete(key)
    return '', 204

# ---- 12: Update Enrollment ----
@app.route('/courses/<int:course_id>/students', methods=['PATCH'])
def update_enrollment(course_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('courses', course_id)
    course = ds_client.get(key)
    if not course:
        return jsonify({'Error': 'Not found'}), 404

    requester = get_user_by_sub(payload['sub'])
    is_admin = requester and requester['role'] == 'admin'
    is_instructor = requester and requester['role'] == 'instructor' and requester.key.id == course['instructor_id']

    if not is_admin and not is_instructor:
        return jsonify({'Error': 'Forbidden'}), 403

    body = request.get_json()
    add = body.get('add', [])
    remove = body.get('remove', [])

    # Can't add and remove same student
    if set(add) & set(remove):
        return jsonify({'Error': 'Enrollment data is invalid'}), 409

    for student_id in add:
        query = ds_client.query(kind='enrollments')
        query.add_filter('course_id', '=', course_id)
        query.add_filter('student_id', '=', student_id)
        if not list(query.fetch(limit=1)):
            enroll_key = ds_client.key('enrollments')
            enroll = datastore.Entity(key=enroll_key)
            enroll.update({'course_id': course_id, 'student_id': student_id})
            ds_client.put(enroll)

    for student_id in remove:
        query = ds_client.query(kind='enrollments')
        query.add_filter('course_id', '=', course_id)
        query.add_filter('student_id', '=', student_id)
        results = list(query.fetch(limit=1))
        if results:
            ds_client.delete(results[0].key)

    return '', 200

# ---- 13: Get Enrollment ----
@app.route('/courses/<int:course_id>/students', methods=['GET'])
def get_enrollment(course_id):
    payload = verify_jwt(request)
    if payload is None:
        return jsonify({'Error': 'Missing or invalid JWT'}), 401

    key = ds_client.key('courses', course_id)
    course = ds_client.get(key)
    if not course:
        return jsonify({'Error': 'Not found'}), 404

    requester = get_user_by_sub(payload['sub'])
    is_admin = requester and requester['role'] == 'admin'
    is_instructor = requester and requester['role'] == 'instructor' and requester.key.id == course['instructor_id']

    if not is_admin and not is_instructor:
        return jsonify({'Error': 'Forbidden'}), 403

    query = ds_client.query(kind='enrollments')
    query.add_filter('course_id', '=', course_id)
    enrollments = list(query.fetch())
    return jsonify([e['student_id'] for e in enrollments]), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)