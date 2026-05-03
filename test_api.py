"""
test_api.py
-----------
Automated security tests for SecureShield RBAC API
"""

import requests
import time

BASE_URL = "http://127.0.0.1:5000"

def test_register_admin():
    print("\n=== Test 1: Register Admin ===")
    response = requests.post(f'{BASE_URL}/register', json={
        'username': 'admin',
        'password': 'AdminPass123',
        'role': 'admin'
    })
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 201

def test_register_user():
    print("\n=== Test 2: Register User ===")
    response = requests.post(f'{BASE_URL}/register', json={
        'username': 'user1',
        'password': 'UserPass123',
        'role': 'user'
    })
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 201

def test_duplicate_registration():
    print("\n=== Test 3: Duplicate Registration ===")
    response = requests.post(f'{BASE_URL}/register', json={
        'username': 'user1',
        'password': 'UserPass123',
        'role': 'user'
    })
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 409

def test_login_admin():
    print("\n=== Test 4: Login Admin ===")
    response = requests.post(f'{BASE_URL}/login', json={
        'username': 'admin',
        'password': 'AdminPass123'
    })
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 200
    return response.json()['token']  # ← تغيير هنا

def test_login_user():
    print("\n=== Test 5: Login User ===")
    response = requests.post(f'{BASE_URL}/login', json={
        'username': 'user1',
        'password': 'UserPass123'
    })
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 200
    return response.json()['token']  # ← تغيير هنا

def test_admin_access(admin_token):
    print("\n=== Test 6: Admin Access to /users ===")
    response = requests.get(f'{BASE_URL}/users', 
                           headers={'Authorization': f'Bearer {admin_token}'})
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 200

def test_user_access_denied(user_token):
    print("\n=== Test 7: User Access to /users (Should Fail) ===")
    response = requests.get(f'{BASE_URL}/users',
                           headers={'Authorization': f'Bearer {user_token}'})
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 403

def test_profile_access(user_token):
    print("\n=== Test 8: Profile Access ===")
    response = requests.get(f'{BASE_URL}/profile',
                           headers={'Authorization': f'Bearer {user_token}'})
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 200

def test_logout(user_token):
    print("\n=== Test 9: Logout ===")
    response = requests.post(f'{BASE_URL}/logout',
                            headers={'Authorization': f'Bearer {user_token}'})
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 200
    return user_token

def test_blacklisted_token(token):
    print("\n=== Test 10: Use Blacklisted Token (Should Fail) ===")
    response = requests.get(f'{BASE_URL}/profile',
                           headers={'Authorization': f'Bearer {token}'})
    print(f"Status: {response.status_code}, Response: {response.json()}")
    assert response.status_code == 401

if __name__ == '__main__':
    try:
        print("=" * 50)
        print("SecureShield RBAC API - Security Tests")
        print("=" * 50)
        
        test_register_admin()
        time.sleep(0.5)
        
        test_register_user()
        time.sleep(0.5)
        
        test_duplicate_registration()
        time.sleep(0.5)
        
        admin_token = test_login_admin()
        time.sleep(0.5)
        
        user_token = test_login_user()
        time.sleep(0.5)
        
        test_admin_access(admin_token)
        time.sleep(0.5)
        
        test_user_access_denied(user_token)
        time.sleep(0.5)
        
        test_profile_access(user_token)
        time.sleep(0.5)
        
        revoked_token = test_logout(user_token)
        time.sleep(0.5)
        
        test_blacklisted_token(revoked_token)
        
        print("\n" + "=" * 50)
        print("✅ ALL TESTS PASSED!")
        print("=" * 50)
        
    except AssertionError as e:
        print("\n" + "=" * 50)
        print("❌ TEST FAILED!")
        print("=" * 50)
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Cannot connect to server!")
        print("Make sure the server is running on http://127.0.0.1:5000")
