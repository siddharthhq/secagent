from django.urls import path, re_path

from . import views

urlpatterns = [
    path('posts/<int:post_id>/', views.post_detail),
    re_path(r'^search/(?P<query>[^/]+)/$', views.search),
    path('posts/', views.PostListView.as_view()),
]
