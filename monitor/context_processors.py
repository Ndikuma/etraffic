def security_context(request):
    if not request.user.is_authenticated:
        return {}
    from .models import SecurityEvent
    return {
        "unacked_events": SecurityEvent.objects.filter(acknowledged=False).exclude(severity="info").count()
    }
