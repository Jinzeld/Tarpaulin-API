from google.cloud import datastore

client = datastore.Client(project='assign6-zhenjin')

users = [
    {'role': 'admin',      'sub': '', 'username': 'admin1@osu.com'},
    {'role': 'instructor', 'sub': '', 'username': 'instructor1@osu.com'},
    {'role': 'instructor', 'sub': '', 'username': 'instructor2@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student1@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student2@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student3@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student4@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student5@osu.com'},
    {'role': 'student',    'sub': '', 'username': 'student6@osu.com'},
]

for u in users:
    key = client.key('users')
    entity = datastore.Entity(key=key)
    entity.update({'role': u['role'], 'sub': ''})
    client.put(entity)
    print(f"Created {u['username']} with id {entity.key.id}")