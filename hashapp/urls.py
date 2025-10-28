from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('file-hash/', views.file_hash, name='file_hash'),
    path('verify-file/', views.verify_file, name='verify_file'),
    path('password-create/', views.create_password, name='password_create'),
    path('password-verify/', views.verify_password, name='password_verify'),
    path('hmac-demo/', views.hmac_demo, name='hmac_demo'),
]
