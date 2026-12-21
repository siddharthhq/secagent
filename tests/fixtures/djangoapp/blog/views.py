from django.http import JsonResponse
from django.views import View


def post_detail(request, post_id):
    return JsonResponse({"id": post_id})


def search(request):
    q = request.GET.get("q", "")
    return JsonResponse({"q": q})


class PostListView(View):
    def get(self, request):
        page = request.GET.get("page", "1")
        return JsonResponse({"page": page})

    def post(self, request):
        title = request.POST.get("title", "")
        return JsonResponse({"title": title})
