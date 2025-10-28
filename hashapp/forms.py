from django import forms

class UploadFileForm(forms.Form):
    file = forms.FileField()

class HashVerifyForm(forms.Form):
    file = forms.FileField()
    expected_hash = forms.CharField()
    algorithm = forms.ChoiceField(
        choices=[('sha256','SHA256'),('sha384','SHA384'),('sha512','SHA512')]
    )

class PasswordCreateForm(forms.Form):
    username = forms.CharField()
    password = forms.CharField(widget=forms.PasswordInput)
    algorithm = forms.ChoiceField(
        label='Algoritmo',
        choices=[('bcrypt','bcrypt'),('sha256_crypt','sha256_crypt'),('pbkdf2','pbkdf2')]
    )

class PasswordVerifyForm(forms.Form):
    username = forms.CharField()
    password = forms.CharField(widget=forms.PasswordInput)
