import hashlib, hmac, secrets
from django.shortcuts import render
from .forms import UploadFileForm, HashVerifyForm, PasswordCreateForm, PasswordVerifyForm
from .models import PasswordEntry
from passlib.hash import bcrypt, sha256_crypt

def file_hash_bytes(fileobj, algo='sha256'):
    h = hashlib.new(algo)
    for chunk in fileobj.chunks():
        h.update(chunk)
    return h.hexdigest()

def index(request):
    return render(request, 'hashapp/index.html')

def file_hash(request):
    if request.method == 'POST':
        form = UploadFileForm(request.POST, request.FILES)
        algo = request.POST.get('algorithm','sha256')
        if form.is_valid():
            f = form.cleaned_data['file']
            digest = file_hash_bytes(f, algo=algo)
            return render(request, 'hashapp/file_hash.html', {'digest': digest, 'algorithm': algo})
    else:
        form = UploadFileForm()
    return render(request, 'hashapp/file_hash.html', {'form': form})

def verify_file(request):
    result = None
    if request.method == 'POST':
        form = HashVerifyForm(request.POST, request.FILES)
        if form.is_valid():
            f = form.cleaned_data['file']
            expected = form.cleaned_data['expected_hash'].strip().lower()
            algo = form.cleaned_data['algorithm']
            computed = file_hash_bytes(f, algo=algo)
            result = (computed.lower() == expected.lower())
            return render(request, 'hashapp/verify_file.html', {'result': result, 'computed': computed, 'expected': expected, 'algorithm': algo})
    else:
        form = HashVerifyForm()
    return render(request, 'hashapp/verify_file.html', {'form': form})

def create_password(request):
    import hashlib, secrets
    from passlib.hash import bcrypt, sha256_crypt
    message = None

    if request.method == 'POST':
        form = PasswordCreateForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            algo = form.cleaned_data['algorithm']
            try:
                if algo == 'bcrypt':
                    password = password[:72]
                    try:
                        hashed = bcrypt.hash(password)
                    except Exception:
                        # es solo en caso de error con bcrypt
                        hashed = sha256_crypt.hash(password)
                    PasswordEntry.objects.create(
                        username=username,
                        password_hash=hashed,
                        algorithm='bcrypt'
                    )
                elif algo == 'sha256_crypt':
                    hashed = sha256_crypt.hash(password)
                    PasswordEntry.objects.create(
                        username=username,
                        password_hash=hashed,
                        algorithm='sha256_crypt'
                    )
                elif algo == 'pbkdf2':
                    salt = secrets.token_bytes(16)
                    iterations = 100_000
                    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
                    PasswordEntry.objects.create(
                    username=username,
                    password_hash=dk.hex(),
                    algorithm='pbkdf2',
                    salt=salt,  # se guardan los bytes directos para evitar errores
                    iterations=iterations
                    )
                message = f"Usuario {username} guardado correctamente con {algo}."
            except Exception as e:
                message = f"Ocurrió un error al crear la contraseña: {str(e)}"
    else:
        form = PasswordCreateForm()
    return render(request, 'hashapp/password_create.html', {
        'form': form,
        'message': message
    })

def verify_password(request):
    message = None
    success = False
    if request.method == 'POST':
        form = PasswordVerifyForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            try:
                entry = PasswordEntry.objects.get(username=username)
                if entry.algorithm == 'bcrypt':
                    success = bcrypt.verify(password, entry.password_hash)
                elif entry.algorithm == 'sha256_crypt':
                    success = sha256_crypt.verify(password, entry.password_hash)
                elif entry.algorithm == 'pbkdf2':
                    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), entry.salt, entry.iterations)
                    success = (dk.hex() == entry.password_hash)
                message = 'Contraseña correcta' if success else 'Contraseña incorrecta'
            except PasswordEntry.DoesNotExist:
                message = 'Usuario no encontrado'
    else:
        form = PasswordVerifyForm()
    return render(request, 'hashapp/password_verify.html', {'form': form, 'message': message, 'success': success})

def hmac_sign(message, key=None, algo='sha256'):
    if key is None:
        key = secrets.token_bytes(32)  # Genera clave aleatoria si no se proporciona
    hash_func = getattr(hashlib, algo)  # Obtiene la función hash de hashlib (sha256, sha384, sha512)
    sig = hmac.new(key, message.encode(), hash_func).hexdigest()
    return sig, key

def hmac_demo(request):
    context = {'algorithm': 'sha256'}  # Valor por defecto para evitar errores en el template

    if request.method == 'POST':
        text = request.POST.get('text', '')
        algo = request.POST.get('algorithm', 'sha256')
        key_input = request.POST.get('key', '')

        # Determinar la clave: usar la ingresada o generar nueva
        if key_input:
            key = key_input.encode()
        else:
            key = None

        # Generar firma HMAC
        sig, key = hmac_sign(text, key, algo)

        # Verificación con la misma clave
        hash_func = getattr(hashlib, algo)
        verify = hmac.new(key, text.encode(), hash_func).hexdigest() == sig

        # Actualizar contexto para template
        context.update({
            'text': text,
            'sig': sig,
            'verify': verify,
            'key_hex': key.hex(),
            'algorithm': algo
        })

    return render(request, 'hashapp/hmac_demo.html', context)

