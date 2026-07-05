uv venv
uv pip install -r requirements.txt
uv run python manage.py migrate
uv run python manage.py shell -c "from otp.models import OtpEntry; [e.save(update_fields=['secret']) for e in OtpEntry.objects.all()]"
uv run python manage.py collectstatic --noinput