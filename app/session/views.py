import json
import logging
from datetime import datetime, timedelta, timezone

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.conf import settings
import requests
import jwt

logger = logging.getLogger(__name__)

@csrf_exempt
@require_http_methods(["POST"])
def google_login_view(request):
    """
    Handle Google authentication by validating ID token and returning JWT tokens
    """
    try:
        # Parse request body
        data = json.loads(request.body)
        id_token_google = data.get('id_token')
        
        if not id_token_google:
            return JsonResponse(
                {'error': 'id_token is required'}, 
                status=400
            )
        
        # Verify the token with Google's API
        google_response = requests.get(
            f'https://oauth2.googleapis.com/tokeninfo?id_token={id_token_google}'
        )
        
        if google_response.status_code != 200:
            logger.warning(f"Google token validation failed: {google_response.status_code}")
            return JsonResponse(
                {'error': 'Invalid Google ID token'}, 
                status=400
            )
        
        idinfo = google_response.json()
        
        # Extract user ID for JWT generation
        google_user_id = idinfo['sub']
        
        # Generate JWT tokens
        access_token = generate_access_token(google_user_id)
        refresh_token = generate_refresh_token(google_user_id)
        
        return JsonResponse({
            'access_token': access_token,
            'refresh_token': refresh_token,
            'token_type': 'Bearer',
            'expires_in': 3600  # 1 hour
        })
        
    except json.JSONDecodeError:
        return JsonResponse(
            {'error': 'Invalid JSON'}, 
            status=400
        )
    except Exception as e:
        logger.error(f"Unexpected error in google_login_view: {e}")
        return JsonResponse(
            {'error': 'Internal server error'}, 
            status=400
        )


def generate_access_token(user_id):
    """Generate JWT access token"""
    payload = {
        'user_id': user_id,
        'type': 'access',
        'exp': datetime.now(timezone.utc) + timedelta(hours=1),
        'iat': datetime.now(timezone.utc)
    }
    
    # Get JWT secret key from environment
    secret_key = settings.GOOGLE_JWT_SECRET_KEY
    
    return jwt.encode(payload, secret_key, algorithm='HS256')


def generate_refresh_token(user_id):
    """Generate JWT refresh token"""
    payload = {
        'user_id': user_id,
        'type': 'refresh',
        'exp': datetime.now(timezone.utc) + timedelta(days=30),
        'iat': datetime.now(timezone.utc)
    }
    
    # Get JWT secret key from environment
    secret_key = settings.GOOGLE_JWT_SECRET_KEY
    
    return jwt.encode(payload, secret_key, algorithm='HS256')
