"""Django route extraction: urls.py -> views, include() chains, path()/re_path() converters, FBV and CBV.
No Docker, no model: pure ast parsing, same as the Flask/FastAPI extractor."""
from pathlib import Path

from secagent import routes

FIXTURE = Path(__file__).parent / "fixtures" / "djangoapp"


def by_route(tmp_path, files: dict):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return {(r["route"], r["methods"][0]): r for r in routes.enumerate_routes(tmp_path)}


def test_fixture_resolves_include_fbv_and_cbv():
    r = {(x["route"], x["methods"][0]): x for x in routes.enumerate_routes(FIXTURE)}
    assert r[("/blog/posts/<int:post_id>/", "GET")]["locations"] == {"post_id": "path"}
    assert r[("/blog/posts/<int:post_id>/", "GET")]["file"] == "blog/views.py"
    assert r[("/blog/search/<query>/", "GET")]["locations"] == {"query": "path", "q": "query"}
    assert r[("/blog/posts/", "GET")]["locations"] == {"page": "query"}
    assert r[("/blog/posts/", "GET")]["file"] == "blog/views.py"
    assert r[("/blog/posts/", "POST")]["locations"] == {"title": "form"}


def test_require_http_methods_decorator_narrows_methods(tmp_path):
    r = by_route(tmp_path, {
        "urls.py": "from django.urls import path\nfrom . import views\n"
                   "urlpatterns = [path('ping/', views.ping)]\n",
        "views.py": "from django.views.decorators.http import require_POST\n"
                    "@require_POST\ndef ping(request):\n    return None\n",
    })
    assert ("/ping/", "POST") in r and ("/ping/", "GET") not in r


def test_bare_and_typed_path_converters(tmp_path):
    r = by_route(tmp_path, {
        "urls.py": "from django.urls import path\nfrom . import views\n"
                   "urlpatterns = [path('a/<id>/', views.a), path('b/<uuid:token>/', views.a),"
                   " path('c/<slug:name>/', views.a)]\n",
        "views.py": "def a(request, **kw):\n    return None\n",
    })
    assert {k[0] for k in r} == {"/a/<id>/", "/b/<uuid:token>/", "/c/<slug:name>/"}


def test_include_cycle_does_not_hang(tmp_path):
    r = by_route(tmp_path, {
        "a/urls.py": "from django.urls import path, include\n"
                     "urlpatterns = [path('a/', include('b.urls'))]\n",
        "b/urls.py": "from django.urls import path, include\n"
                     "urlpatterns = [path('b/', include('a.urls'))]\n",
    })
    assert r == {}  # no views anywhere; mainly proves the include-cycle guard stops recursion


def test_source_route_wins_over_openapi_spec_for_django_too(tmp_path):
    r = by_route(tmp_path, {
        "urls.py": "from django.urls import path\nfrom . import views\n"
                   "urlpatterns = [path('users/', views.list_users)]\n",
        "views.py": "def list_users(request):\n    return None\n",
        "openapi.yaml": (
            "openapi: '3.0.0'\ninfo:\n  title: t\n  version: '1'\n"
            "paths:\n  /users/:\n    get: {}\n"
        ),
    })
    assert r[("/users/", "GET")]["file"] == "views.py"
