from django.urls import path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("groups", views.OtpGroupViewSet, basename="otp-group")
router.register("entries", views.OtpEntryViewSet, basename="otp-entry")

urlpatterns = [
    path("codes/", views.CodesView.as_view(), name="otp-codes"),
    path("codes/order/", views.CodeOrderView.as_view(), name="otp-codes-order"),
    path("entries/export/", views.ExportEntriesView.as_view(), name="otp-entries-export"),
]

urlpatterns += router.urls
