from django.urls import path
from . import views

app_name = 'session'

urlpatterns = [
    path('v1/session/google', views.google_login_view, name='google_login'),
]
