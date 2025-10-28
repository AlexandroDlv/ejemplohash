from django.db import models

class PasswordEntry(models.Model):
    username = models.CharField(max_length=150, unique=True)
    password_hash = models.TextField()
    algorithm = models.CharField(max_length=50)
    salt = models.BinaryField(null=True, blank=True)
    iterations = models.IntegerField(null=True, blank=True)

    def __str__(self):
        return f"{self.username} ({self.algorithm})"
