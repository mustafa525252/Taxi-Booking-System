from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.decorators import user_passes_test
from django.http import HttpResponseForbidden
import random
import re
import secrets
from datetime import timedelta
from django.utils import timezone
from django.core.mail import send_mail
from django.contrib.auth import get_user_model
from django.db import transaction
from .models import AdminAccount, AdminPasswordResetOTP, CustomerProfile, Driver, UserPasswordResetOTP, DriverPasswordResetOTP, Taxi, Booking
from django.shortcuts import get_object_or_404
import uuid
from django.db.models import Q
from decimal import Decimal, InvalidOperation
from django.contrib.auth import logout

# Create your views here.    

def landing_page(request):
    return render(request, 'User/landing_page.html')

def login_view(request):

    if request.user.is_authenticated:

        if request.user.is_staff:
            return redirect('dashboard')

        if Driver.objects.filter(user=request.user).exists():
            return redirect('driver_dashboard')

        return redirect('user_dashboard')

    if request.method == 'POST':

        role = request.POST.get('role')
        identity = request.POST.get('identity', '').strip()
        password = request.POST.get('password', '')

        if not identity or not password:
            messages.error(request, "Please enter your login credentials.")

        else:

            if role == 'admin':

                # Admin login using custom AdminAccount
                admin = AdminAccount.objects.filter(
                    username__iexact=identity
                ).first()

                if admin and admin.check_password(password):

                    # Find matching Django User
                    django_user = User.objects.filter(
                        username__iexact=admin.username,
                        is_staff=True,
                        is_superuser=True,
                        is_active=True
                    ).first()

                    if django_user:
                        login(request, django_user)

                        if request.POST.get('remember'):
                            request.session.set_expiry(1209600)
                        else:
                            request.session.set_expiry(0)

                        return redirect('dashboard')

                messages.error(
                    request,
                    "Invalid admin username or password."
                )

            elif role == 'user':

                # Normal customer login using email
                normal_user = User.objects.filter(
                    email__iexact=identity,
                    is_staff=False,
                    is_active=True
                ).first()

                if normal_user:
                    user = authenticate(
                        request,
                        username=normal_user.username,
                        password=password
                    )

                    if user is not None:
                        login(request, user)

                        if request.POST.get('remember'):
                            request.session.set_expiry(1209600)
                        else:
                            request.session.set_expiry(0)

                        return redirect('user_dashboard')

                messages.error(request, "Invalid email or password.")

            elif role == 'driver':

                # Driver login using email
                driver_user = User.objects.filter(
                    email__iexact=identity,
                    is_staff=False,
                    is_active=True
                ).first()

                if driver_user and Driver.objects.filter(user=driver_user).exists():

                    user = authenticate(
                        request,
                        username=driver_user.username,
                        password=password
                    )

                    if user is not None:
                        login(request, user)

                        if request.POST.get('remember'):
                            request.session.set_expiry(1209600)
                        else:
                            request.session.set_expiry(0)

                        return redirect('driver_dashboard')

                messages.error(
                    request,
                    "Invalid driver email or password."
                )

            else:
                messages.error(request, "Invalid account type.")

    if request.GET.get('role') == 'admin':
        return render(request, 'User/admin_login.html')

    elif request.GET.get('role') == 'driver':
        return render(request, 'User/driver_login.html')

    return render(request, 'User/user_login.html')



def logout_view(request):
    logout(request)
    messages.success(request, "You have been logged out successfully.")
    return redirect('login')

@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)


def dashboard(request):
    from .models import AdminAccount

    admin_account = AdminAccount.objects.filter(
        username=request.user.username
    ).first()

    context = {
        'admin_name': (
            admin_account.full_name
            if admin_account and admin_account.full_name
            else request.user.username
        ),
        'admin_email': request.user.email,
        'admin_profile': (
            admin_account.profile_image
            if admin_account and admin_account.profile_image
            else None
        ),
    }

    return render(request, 'core/dashboard.html', context)

@login_required
def user_dashboard(request):
    return render(request, 'User/user_dashboard.html')


def admin_register(request):

    if request.method == 'POST':

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not all([full_name, email, username, password, confirm_password]):
            messages.error(request, "All fields are required.")

        elif password != confirm_password:
            messages.error(request, "Passwords do not match.")

        elif len(password) < 8:
            messages.error(request, "Password must contain at least 8 characters.")

        elif AdminAccount.objects.filter(email__iexact=email).exists():
            messages.error(request, "Email already registered.")

        elif AdminAccount.objects.filter(username__iexact=username).exists():
            messages.error(request, "Username already exists.")

        elif User.objects.filter(username__iexact=username).exists():
            messages.error(request, "Username already exists in the system.")

        else:
            try:
                with transaction.atomic():

                    admin = AdminAccount(
                        full_name=full_name,
                        email=email,
                        username=username
                    )

                    admin.set_password(password)
                    admin.save()

                    User.objects.create_user(
                        username=username,
                        email=email,
                        password=password,
                        is_staff=True,
                        is_superuser=True
                    )

                messages.success(
                    request,
                    "Admin account registered successfully."
                )

                return redirect('login')

            except Exception as e:
                print("ADMIN REGISTRATION ERROR:", str(e))
                messages.error(
                    request,
                    "Unable to register admin account. Please try again."
                )

    return render(request, 'core/admin_register.html')



def admin_login(request):

    if request.user.is_authenticated:

        if request.user.is_staff and request.user.is_superuser:
            return redirect('dashboard')

        messages.error(request, "You are already logged in with another account.")
        return redirect('login')

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()
        password = request.POST.get('password', '')

        if not email or not password:
            messages.error(request, "Please enter your email and password.")

        else:

            admin = AdminAccount.objects.filter(
                email__iexact=email
            ).first()

            if admin and admin.check_password(password):

                django_user = User.objects.filter(
                    username=admin.username,
                    is_staff=True,
                    is_superuser=True,
                    is_active=True
                ).first()

                if django_user:
                    login(request, django_user)

                    if request.POST.get('remember'):
                        request.session.set_expiry(1209600)
                    else:
                        request.session.set_expiry(0)

                    return redirect('dashboard')

            messages.error(request, "Invalid admin email or password.")

    return render(request, 'core/admin_login.html')

def admin_forgot_password(request):

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()

        request.session.pop('admin_reset_email', None)

        if not email:
            messages.error(request, "Please enter your email address.")

        else:
            admin = AdminAccount.objects.filter(
                email__iexact=email
            ).first()

            if admin:

                # Generate a six-digit OTP
                otp = str(random.randint(100000, 999999))

                # Remove previous unused OTPs
                AdminPasswordResetOTP.objects.filter(
                    admin=admin,
                    is_used=False
                ).delete()

                # Set OTP expiry to five minutes
                expiry_time = timezone.now() + timedelta(minutes=5)

                # Save OTP in database
                otp_record = AdminPasswordResetOTP.objects.create(
                    admin=admin,
                    otp_code=otp,
                    expires_at=expiry_time
                )

                try:
                    result = send_mail(
                        subject='Taxi Booking System - Password Reset OTP',
                        message=(
                            f'Hello {admin.full_name},\n\n'
                            f'Your password reset OTP is: {otp}\n\n'
                            'This OTP is valid for 5 minutes.\n'
                            'Please do not share this OTP with anyone.\n\n'
                            'Regards,\nTaxi Booking System'
                        ),
                        from_email=None,
                        recipient_list=[admin.email],
                        fail_silently=False
                    )

                    if result == 1:

                        request.session['admin_reset_email'] = admin.email

                        return redirect('admin_verify_otp')

                    else:
                        otp_record.delete()

                        messages.error(
                            request,
                            "Unable to generate OTP. Please try again."
                        )

                except Exception as e:
                    otp_record.delete()

                    print("EMAIL ERROR:", str(e))

                    messages.error(
                        request,
                        "OTP generation failed. Please try again."
                    )

            else:
                messages.error(
                    request,
                    "This email address is not registered. Please enter a registered admin email."
                )

    return render(request, 'core/admin_forgot_password.html')




def admin_verify_otp(request):

    email = request.session.get('admin_reset_email')

    if not email:
        messages.error(request, "Please request a new OTP first.")
        return redirect('admin_forgot_password')

    admin = AdminAccount.objects.filter(
        email__iexact=email
    ).first()

    if not admin:
        request.session.pop('admin_reset_email', None)
        messages.error(request, "Admin account not found.")
        return redirect('admin_forgot_password')

    otp_record = AdminPasswordResetOTP.objects.filter(
        admin=admin,
        is_used=False
    ).order_by('-created_at').first()

    if not otp_record:
        messages.error(request, "No active OTP found. Please request a new OTP.")
        return redirect('admin_forgot_password')

    if otp_record.is_expired():
        otp_record.delete()
        request.session.pop('admin_reset_email', None)
        messages.error(request, "OTP expired. Please request a new OTP.")
        return redirect('admin_forgot_password')

    if request.method == 'POST':

        entered_otp = request.POST.get('otp', '').strip()

        if not entered_otp:
            messages.error(request, "Please enter your OTP.")

        elif otp_record.attempts >= 5:
            otp_record.delete()
            request.session.pop('admin_reset_email', None)

            messages.error(
                request,
                "Maximum OTP attempts exceeded. Please request a new OTP."
            )

            return redirect('admin_forgot_password')

        elif entered_otp != otp_record.otp_code:

            otp_record.attempts += 1
            otp_record.save(update_fields=['attempts'])

            messages.error(
                request,
                f"Invalid OTP. {5 - otp_record.attempts} attempts remaining."
            )

        else:

            request.session['admin_otp_verified'] = True
            request.session['admin_verified_otp_id'] = otp_record.id

            messages.success(
                request,
                "OTP verified successfully."
            )

            return redirect('admin_reset_password')

    return render(request, 'core/admin_verify_otp.html')



User = get_user_model()

def admin_reset_password(request):
    email = request.session.get('admin_reset_email')
    otp_verified = request.session.get('admin_otp_verified')
    otp_id = request.session.get('admin_verified_otp_id')

    # Ensure the admin has verified the OTP
    if not email or not otp_verified or not otp_id:
        messages.error(request, "Please verify your OTP first.")
        return redirect('admin_forgot_password')

    admin = AdminAccount.objects.filter(email__iexact=email).first()

    if not admin:
        messages.error(request, "Admin account not found.")
        return redirect('admin_forgot_password')

    otp_record = AdminPasswordResetOTP.objects.filter(
        id=otp_id,
        admin=admin,
        is_used=False
    ).first()

    if not otp_record or otp_record.is_expired():
        request.session.pop('admin_reset_email', None)
        request.session.pop('admin_otp_verified', None)
        request.session.pop('admin_verified_otp_id', None)

        messages.error(request, "OTP is invalid or expired. Please request a new OTP.")
        return redirect('admin_forgot_password')

    if request.method == 'POST':
        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not new_password or not confirm_password:
            messages.error(request, "Please fill in both password fields.")

        elif len(new_password) < 8:
            messages.error(request, "Password must contain at least 8 characters.")

        elif new_password != confirm_password:
            messages.error(request, "Passwords do not match.")

        else:
            try:
                with transaction.atomic():
                    # Recheck OTP inside the transaction
                    otp_record = AdminPasswordResetOTP.objects.select_for_update().filter(
                        id=otp_id,
                        admin=admin,
                        is_used=False
                    ).first()

                    if not otp_record or otp_record.is_expired():
                        messages.error(request, "OTP is invalid or expired. Please request a new OTP.")
                        return redirect('admin_forgot_password')

                    # Find the matching Django admin user
                    django_user = User.objects.filter(
                        username__iexact=admin.username,
                        is_staff=True,
                        is_superuser=True,
                        is_active=True
                    ).first()

                    if not django_user:
                        messages.error(request, "Matching Django admin account was not found.")
                        return redirect('admin_forgot_password')

                    # Update both passwords
                    admin.set_password(new_password)
                    admin.save(update_fields=['password'])

                    django_user.set_password(new_password)
                    django_user.save(update_fields=['password'])

                    # Prevent OTP reuse
                    otp_record.is_used = True
                    otp_record.save(update_fields=['is_used'])

                # Clear password-reset session data
                request.session.pop('admin_reset_email', None)
                request.session.pop('admin_otp_verified', None)
                request.session.pop('admin_verified_otp_id', None)

                messages.success(request, "Password reset successfully. Please log in with your new password.")
                return redirect('admin_login')

            except Exception as e:
                print("PASSWORD RESET ERROR:", str(e))
                messages.error(request, "Unable to reset password. Please try again.")

    return render(request, 'core/admin_reset_password.html')


@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def drivers_page(request):
    search_query = request.GET.get('q', '').strip()

    drivers = Driver.objects.select_related('user').all().order_by('-created_at')

    if search_query:
        drivers = drivers.filter(
            Q(user__first_name__icontains=search_query) |
            Q(user__last_name__icontains=search_query) |
            Q(user__username__icontains=search_query) |
            Q(user__email__icontains=search_query) |
            Q(mobile__icontains=search_query) |
            Q(license_number__icontains=search_query)
        )

    context = {
        'drivers': drivers,
        'total_drivers': Driver.objects.count(),
        'search_query': search_query,
    }

    return render(request, 'core/driver_list.html', context)



@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def users_page(request):
    return render(request, 'core/module_placeholder.html', {
        'module_title': 'Users',
        'module_icon': 'fa-users',
        'module_description': 'User management features will be available here soon.'
    })


@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def bookings_page(request):
    return render(request, 'core/module_placeholder.html', {
        'module_title': 'Bookings',
        'module_icon': 'fa-calendar-check',
        'module_description': 'Booking management features will be available here soon.'
    })


@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def user_list(request):
    customers = CustomerProfile.objects.select_related('user').all().order_by('-created_at')

    context = {
        'customers': customers,
        'total_users': customers.count(),
    }

    return render(request, 'core/user_list.html', context)

@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def user_detail(request, user_id):
    customer = get_object_or_404(
        CustomerProfile.objects.select_related('user'),
        id=user_id
    )

    context = {
        'customer': customer,
    }

    return render(request, 'core/user_detail.html', context)



@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def add_customer(request):

    if request.method == 'POST':

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        mobile = request.POST.get('mobile', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        # Validate required fields
        if not all([full_name, email, mobile, password, confirm_password]):
            messages.error(request, "All fields are required.")

        elif password != confirm_password:
            messages.error(request, "Passwords do not match.")

        elif len(password) < 8:
            messages.error(request, "Password must contain at least 8 characters.")

        elif User.objects.filter(email__iexact=email).exists():
            messages.error(request, "This email address is already registered.")

        elif CustomerProfile.objects.filter(mobile=mobile).exists():
            messages.error(request, "This mobile number is already registered.")

        else:
            try:
                with transaction.atomic():

                    # Create a unique username
                    username = f"customer_{uuid.uuid4().hex[:12]}"

                    # Create Django User account
                    customer_user = User.objects.create_user(
                        username=username,
                        email=email,
                        password=password,
                        is_staff=False,
                        is_superuser=False,
                        is_active=True
                    )

                    # Create Customer Profile
                    CustomerProfile.objects.create(
                        user=customer_user,
                        full_name=full_name,
                        mobile=mobile
                    )

                messages.success(
                    request,
                    "Customer registered successfully!"
                )

                return redirect('user_list')

            except Exception as e:
                print("CUSTOMER REGISTRATION ERROR:", str(e))
                messages.error(
                    request,
                    "Unable to register customer. Please try again."
                )

    return render(request, 'core/add_customer.html')



@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def driver_detail(request, driver_id):
    driver = get_object_or_404(
        Driver.objects.select_related('user'),
        id=driver_id
    )

    context = {
        'driver': driver,
        'bookings': [],
        'total_bookings': 0,
    }

    return render(request, 'core/driver_detail.html', context)

@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def add_driver(request):

    if request.method == 'POST':
        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        mobile = request.POST.get('mobile', '').strip()
        license_number = request.POST.get('license_number', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not all([
            full_name, email, mobile,
            license_number, password, confirm_password
        ]):
            messages.error(request, 'Please fill in all fields.')

        elif password != confirm_password:
            messages.error(request, 'Passwords do not match.')

        elif User.objects.filter(email__iexact=email).exists():
            messages.error(request, 'This email is already registered.')

        elif Driver.objects.filter(mobile=mobile).exists():
            messages.error(request, 'This mobile number is already registered.')

        elif Driver.objects.filter(license_number=license_number).exists():
            messages.error(request, 'This license number is already registered.')

        else:
            name_parts = full_name.split()
            first_name = name_parts[0]
            last_name = ' '.join(name_parts[1:])

            username = email.split('@')[0]
            base_username = username
            counter = 1

            while User.objects.filter(username=username).exists():
                username = f'{base_username}{counter}'
                counter += 1

            driver_user = User.objects.create_user(
                username=username,
                first_name=first_name,
                last_name=last_name,
                email=email,
                password=password
            )

            Driver.objects.create(
                user=driver_user,
                mobile=mobile,
                license_number=license_number
            )

            messages.success(request, 'Driver registered successfully!')
            return redirect('drivers')

    return render(request, 'core/add_driver.html')


@user_passes_test(
    lambda user: user.is_authenticated and user.is_staff and user.is_superuser,
    login_url='login'
)
def delete_driver(request, driver_id):
    if request.method == 'POST':
        driver = get_object_or_404(Driver, id=driver_id)

        user = driver.user
        driver_name = user.get_full_name() or user.username

        driver.delete()
        user.delete()

        messages.success(
            request,
            f'Driver "{driver_name}" has been deleted successfully.'
        )

    return redirect('drivers')




import re

def user_register(request):

    if request.method == 'POST':

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        mobile = request.POST.get('mobile', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        # 1. Required field validation
        if not all([full_name, email, mobile, password, confirm_password]):
            messages.error(request, 'Please fill in all fields.')

        # 2. Full name validation
        elif not re.fullmatch(r"[A-Za-z ]+", full_name):
            messages.error(request, 'Full name should contain only letters and spaces.')

        # 3. Email validation
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            messages.error(request, 'Please enter a valid email address.')

        # 4. Mobile number validation
        elif not re.fullmatch(r'[0-9]{10}', mobile):
            messages.error(request, 'Please enter a valid 10-digit mobile number.')

        # 5. Password length validation
        elif len(password) < 8:
            messages.error(request, 'Password must contain at least 8 characters.')

        # 6. Confirm password validation
        elif password != confirm_password:
            messages.error(request, 'Passwords do not match.')

        # 7. Duplicate email validation
        elif User.objects.filter(email__iexact=email).exists():
            messages.error(request, 'This email is already registered.')

        # 8. Duplicate mobile validation
        elif CustomerProfile.objects.filter(mobile=mobile).exists():
            messages.error(request, 'This phone number is already registered.')

        else:

            # Split full name
            name_parts = full_name.split()

            first_name = name_parts[0]
            last_name = ' '.join(name_parts[1:])

            # Generate unique username
            username = email.split('@')[0]
            base_username = username
            counter = 1

            while User.objects.filter(username=username).exists():
                username = f'{base_username}{counter}'
                counter += 1

            # Create Django User
            customer_user = User.objects.create_user(
                username=username,
                first_name=first_name,
                last_name=last_name,
                email=email,
                password=password
            )

            # Create Customer Profile
            CustomerProfile.objects.create(
                user=customer_user,
                full_name=full_name,
                mobile=mobile
            )

            messages.success(
                request,
                'Registration successful! Please log in.'
            )

            return redirect('login')

    return render(request, 'User/user_register.html')




def user_forgot_password(request):

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()

        if not email:
            messages.error(request, 'Please enter your email address.')

        else:
            customer = User.objects.filter(
                email__iexact=email,
                is_staff=False,
                is_active=True
            ).first()

            if not customer:
                messages.error(
                    request,
                    'No registered customer found with this email address.'
                )

            else:
                # Delete previous OTPs
                UserPasswordResetOTP.objects.filter(
                    user=customer
                ).delete()

                # Generate six-digit OTP
                otp = str(secrets.randbelow(900000) + 100000)

                # Store OTP with five-minute expiry
                UserPasswordResetOTP.objects.create(
                    user=customer,
                    otp_code=otp,
                    expires_at=timezone.now() + timedelta(minutes=5)
                )

                # Send OTP email
                send_mail(
                    subject='TaxiBook Password Reset OTP',
                    message=f'Your password reset OTP is {otp}. '
                            'It is valid for 5 minutes.',
                    from_email=None,
                    recipient_list=[customer.email],
                    fail_silently=False
                )

                # Store customer ID in session
                request.session['password_reset_user_id'] = customer.id

                messages.success(
                    request,
                    'OTP generated successfully. Check your server terminal.'
                )

                return redirect('user_verify_otp')

    return render(request, 'User/user_forgot_password.html')





def user_verify_otp(request):

    customer_id = request.session.get('password_reset_user_id')

    if not customer_id:
        messages.error(request, 'Please request a password reset OTP first.')
        return redirect('user_forgot_password')

    customer = User.objects.filter(
        id=customer_id,
        is_staff=False,
        is_active=True
    ).first()

    if not customer:
        request.session.pop('password_reset_user_id', None)
        messages.error(request, 'Customer account not found.')
        return redirect('user_forgot_password')

    if request.method == 'POST':

        otp = request.POST.get('otp', '').strip()
        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not all([otp, new_password, confirm_password]):
            messages.error(request, 'Please fill in all fields.')

        elif not otp.isdigit() or len(otp) != 6:
            messages.error(request, 'Please enter a valid 6-digit OTP.')

        elif new_password != confirm_password:
            messages.error(request, 'Passwords do not match.')

        elif len(new_password) < 8:
            messages.error(request, 'Password must contain at least 8 characters.')

        else:
            otp_record = UserPasswordResetOTP.objects.filter(
                user=customer,
                otp_code=otp,
                is_verified=False
            ).order_by('-created_at').first()

            if not otp_record:
                messages.error(request, 'Invalid OTP. Please try again.')

            elif timezone.now() > otp_record.expires_at:
                otp_record.delete()
                messages.error(request, 'OTP has expired. Please request a new OTP.')

            else:
                # Verify OTP
                otp_record.is_verified = True
                otp_record.save()

                # Reset customer password
                customer.set_password(new_password)
                customer.save()

                # Delete used OTP
                otp_record.delete()

                # Clear password reset session
                request.session.pop('password_reset_user_id', None)

                messages.success(
                    request,
                    'Password reset successful! Please log in with your new password.'
                )

                return redirect('login')

    return render(request, 'User/user_verify_otp.html')



def driver_register(request):

    if request.method == 'POST':

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        license_number = request.POST.get('license_number', '').strip().upper()
        mobile = request.POST.get('mobile', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        # Validate empty fields
        if not all([full_name, email, license_number, mobile, password, confirm_password]):
            messages.error(request, 'Please fill in all fields.')

        # Validate full name
        elif not re.fullmatch(r"[A-Za-z ]+", full_name):
            messages.error(request, 'Full name should contain only letters and spaces.')

        # Validate email format
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            messages.error(request, 'Please enter a valid email address.')

        # Validate mobile number
        elif not re.fullmatch(r'[0-9]{10}', mobile):
            messages.error(request, 'Please enter a valid 10-digit mobile number.')

        # Validate license number
        elif len(license_number) < 5:
            messages.error(request, 'Please enter a valid license number.')

        # Validate password
        elif len(password) < 8:
            messages.error(request, 'Password must contain at least 8 characters.')

        elif password != confirm_password:
            messages.error(request, 'Passwords do not match.')

        # Check duplicate email
        elif User.objects.filter(email__iexact=email).exists():
            messages.error(request, 'This email is already registered.')

        # Check duplicate license
        elif Driver.objects.filter(license_number__iexact=license_number).exists():
            messages.error(request, 'This license number is already registered.')

        # Check duplicate mobile
        elif Driver.objects.filter(mobile=mobile).exists():
            messages.error(request, 'This mobile number is already registered.')

        else:

            name_parts = full_name.split()

            first_name = name_parts[0]
            last_name = ' '.join(name_parts[1:])

            # Generate unique username
            base_username = email.split('@')[0]
            username = base_username
            counter = 1

            while User.objects.filter(username=username).exists():
                username = f'{base_username}{counter}'
                counter += 1

            # Create Django user
            driver_user = User.objects.create_user(
                username=username,
                first_name=first_name,
                last_name=last_name,
                email=email,
                password=password
            )

            # Create driver profile
            Driver.objects.create(
                user=driver_user,
                license_number=license_number,
                mobile=mobile
            )

            messages.success(
                request,
                'Driver registration successful! Please log in.'
            )

            return redirect('login_view')

    return render(request, 'User/driver_register.html')



@login_required(login_url='driver_login')
def driver_dashboard(request):

    driver = Driver.objects.filter(user=request.user).first()

    if not driver:
        messages.error(request, "You do not have a registered driver account.")
        return redirect('driver_login')

    context = {
        'driver': driver,
        'full_name': request.user.get_full_name() or request.user.username,
        'email': request.user.email,
    }

    return render(request, 'Driver/driver_dashboard.html', context)




def driver_login(request):

    if request.user.is_authenticated:

        if Driver.objects.filter(user=request.user).exists():
            return redirect('driver_dashboard')

        messages.error(request, "You are already logged in with another account.")
        return redirect('login')

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()
        password = request.POST.get('password', '')

        if not email or not password:
            messages.error(request, "Please enter your email and password.")

        else:

            # Find registered driver
            driver_user = User.objects.filter(
                email__iexact=email,
                is_staff=False,
                is_active=True
            ).first()

            if driver_user and Driver.objects.filter(user=driver_user).exists():

                user = authenticate(
                    request,
                    username=driver_user.username,
                    password=password
                )

                if user is not None:

                    login(request, user)

                    if request.POST.get('remember'):
                        request.session.set_expiry(1209600)
                    else:
                        request.session.set_expiry(0)

                    return redirect('driver_dashboard')

            messages.error(request, "Invalid driver email or password.")

    return render(request, 'Driver/driver_login.html')



def driver_logout(request):

    if request.method == 'POST':
        logout(request)
        messages.success(request, "You have been logged out successfully.")
        return redirect('driver_login')

    return redirect('driver_dashboard')




def driver_forgot_password(request):

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()

        if not email:
            messages.error(request, "Please enter your email address.")

        else:

            driver = Driver.objects.filter(
                user__email__iexact=email,
                user__is_active=True
            ).select_related('user').first()

            if driver:

                DriverPasswordResetOTP.objects.filter(
                    driver=driver,
                    is_used=False
                ).delete()

                otp = str(secrets.randbelow(900000) + 100000)

                otp_record = DriverPasswordResetOTP.objects.create(
                    driver=driver,
                    otp_code=otp,
                    expires_at=timezone.now() + timedelta(minutes=5)
                )

                try:
                    send_mail(
                        subject='TaxiBook Driver Password Reset OTP',
                        message=(
                            f'Hello {driver.user.first_name},\n\n'
                            f'Your password reset OTP is: {otp}\n\n'
                            'This OTP is valid for 5 minutes.\n'
                            'Do not share this OTP with anyone.'
                        ),
                        from_email=None,
                        recipient_list=[driver.user.email],
                        fail_silently=False
                    )

                except Exception as e:
                    otp_record.delete()
                    print("Driver OTP Email Error:", e)

                    messages.error(
                        request,
                        "Unable to send OTP. Please try again later."
                    )

                    return redirect('driver_forgot_password')

                request.session['driver_reset_otp_id'] = otp_record.id

                messages.success(
                    request,
                    "OTP has been sent to your registered email address."
                )

                return redirect('driver_verify_otp')

            else:
                messages.error(
                    request,
                    "No active driver account found with this email."
                )

    return render(request, 'Driver/driver_forgot_password.html')



def driver_verify_otp(request):

    otp_id = request.session.get('driver_reset_otp_id')

    if not otp_id:
        messages.error(request, "Please request a new OTP.")
        return redirect('driver_forgot_password')

    otp_record = DriverPasswordResetOTP.objects.filter(
        id=otp_id,
        is_used=False
    ).select_related('driver__user').first()

    if not otp_record:
        request.session.pop('driver_reset_otp_id', None)
        messages.error(request, "Invalid or expired OTP. Please request a new one.")
        return redirect('driver_forgot_password')

    if otp_record.is_expired():
        otp_record.delete()
        request.session.pop('driver_reset_otp_id', None)
        messages.error(request, "OTP has expired. Please request a new one.")
        return redirect('driver_forgot_password')

    if request.method == 'POST':

        entered_otp = request.POST.get('otp', '').strip()

        if not entered_otp:
            messages.error(request, "Please enter the OTP.")

        elif otp_record.attempts >= 5:
            otp_record.delete()
            request.session.pop('driver_reset_otp_id', None)
            messages.error(request, "Too many incorrect attempts. Please request a new OTP.")
            return redirect('driver_forgot_password')

        else:

            otp_record.attempts += 1
            otp_record.save(update_fields=['attempts'])

            if entered_otp == otp_record.otp_code:

                request.session['driver_otp_verified'] = True

                return redirect('driver_reset_password')

            messages.error(request, "Incorrect OTP. Please try again.")

    return render(request, 'Driver/driver_verify_otp.html')



def driver_reset_password(request):

    otp_id = request.session.get('driver_reset_otp_id')
    otp_verified = request.session.get('driver_otp_verified')

    if not otp_id or not otp_verified:
        messages.error(request, "Please verify your OTP first.")
        return redirect('driver_forgot_password')

    otp_record = DriverPasswordResetOTP.objects.filter(
        id=otp_id,
        is_used=False
    ).select_related('driver__user').first()

    if not otp_record:
        request.session.pop('driver_reset_otp_id', None)
        request.session.pop('driver_otp_verified', None)

        messages.error(request, "Invalid OTP. Please request a new one.")
        return redirect('driver_forgot_password')

    if otp_record.is_expired():
        otp_record.delete()

        request.session.pop('driver_reset_otp_id', None)
        request.session.pop('driver_otp_verified', None)

        messages.error(request, "Your OTP has expired. Please request a new one.")
        return redirect('driver_forgot_password')

    if request.method == 'POST':

        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not new_password or not confirm_password:
            messages.error(request, "Please fill in both password fields.")

        elif len(new_password) < 8:
            messages.error(request, "Password must contain at least 8 characters.")

        elif new_password != confirm_password:
            messages.error(request, "Passwords do not match.")

        else:

            driver_user = otp_record.driver.user

            driver_user.set_password(new_password)
            driver_user.save()

            otp_record.is_used = True
            otp_record.save(update_fields=['is_used'])

            otp_record.delete()

            request.session.pop('driver_reset_otp_id', None)
            request.session.pop('driver_otp_verified', None)

            messages.success(
                request,
                "Your password has been reset successfully. Please log in."
            )

            return redirect('driver_login')

    return render(request, 'Driver/driver_reset_password.html')


@login_required(login_url='admin_login')
def admin_add_taxi(request):

    if not request.user.is_staff or not request.user.is_superuser:
        messages.error(request, "You are not authorized to access this page.")
        return redirect('admin_login')

    drivers = Driver.objects.select_related('user').all()

    if request.method == 'POST':

        number = request.POST.get('number', '').strip().upper()
        taxi_type = request.POST.get('taxi_type', '')
        source = request.POST.get('source', '').strip()
        destination = request.POST.get('destination', '').strip()
        price = request.POST.get('price', '').strip()
        availability = request.POST.get('availability', 'true')
        driver_id = request.POST.get('driver', '').strip()

        if not all([number, taxi_type, source, destination, price]):
            messages.error(request, "Please fill in all required fields.")

        elif Taxi.objects.filter(number__iexact=number).exists():
            messages.error(request, "This taxi number is already registered.")

        elif taxi_type not in dict(Taxi.TAXI_TYPES):
            messages.error(request, "Please select a valid taxi type.")

        elif availability not in ['true', 'false']:
            messages.error(request, "Please select valid availability.")

        else:
            try:
                taxi_price = Decimal(price)

                if taxi_price <= 0:
                    raise ValueError

                assigned_driver = None

                if driver_id:
                    assigned_driver = Driver.objects.filter(
                        id=driver_id
                    ).first()

                    if not assigned_driver:
                        messages.error(request, "Selected driver does not exist.")
                        return render(
                            request,
                            'core/admin_add_taxi.html',
                            {'drivers': drivers}
                        )

                Taxi.objects.create(
                    number=number,
                    taxi_type=taxi_type,
                    source=source,
                    destination=destination,
                    price=taxi_price,
                    availability=(availability == 'true'),
                    driver=assigned_driver
                )

                messages.success(request, "Taxi added successfully!")
                return redirect('admin_add_taxi')

            except (InvalidOperation, ValueError):
                messages.error(request, "Please enter a valid positive price.")

    context = {
        'drivers': drivers,
        'taxi_types': Taxi.TAXI_TYPES,
    }

    return render(request, 'core/admin_add_taxi.html', context)


@login_required(login_url='admin_login')
def admin_taxi_list(request):

    if not request.user.is_staff or not request.user.is_superuser:
        messages.error(request, "You are not authorized to access this page.")
        return redirect('admin_login')

    taxis = Taxi.objects.select_related(
        'driver__user'
    ).all().order_by('-id')

    search_query = request.GET.get('search', '').strip()

    if search_query:
        taxis = taxis.filter(
            Q(number__icontains=search_query) |
            Q(source__icontains=search_query) |
            Q(destination__icontains=search_query)
        )

    context = {
        'taxis': taxis,
        'search_query': search_query,
    }

    return render(request, 'core/admin_taxi_list.html', context)



@login_required(login_url='admin_login')
def admin_view_taxi(request, taxi_id):

    if not request.user.is_staff or not request.user.is_superuser:
        messages.error(request, "You are not authorized to access this page.")
        return redirect('admin_login')

    taxi = get_object_or_404(
        Taxi.objects.select_related('driver__user'),
        id=taxi_id
    )

    context = {
        'taxi': taxi,
    }

    return render(request, 'core/admin_view_taxi.html', context)





@login_required(login_url='admin_login')
def admin_edit_taxi(request, taxi_id):

    if not request.user.is_staff or not request.user.is_superuser:
        messages.error(request, "You are not authorized to access this page.")
        return redirect('admin_login')

    taxi = get_object_or_404(Taxi, id=taxi_id)
    drivers = Driver.objects.select_related('user').all()

    if request.method == 'POST':

        number = request.POST.get('number', '').strip().upper()
        taxi_type = request.POST.get('taxi_type', '')
        source = request.POST.get('source', '').strip()
        destination = request.POST.get('destination', '').strip()
        price = request.POST.get('price', '').strip()
        availability = request.POST.get('availability', 'true')
        driver_id = request.POST.get('driver', '').strip()

        if not all([number, taxi_type, source, destination, price]):
            messages.error(request, "Please fill in all required fields.")

        elif Taxi.objects.filter(number__iexact=number).exclude(id=taxi.id).exists():
            messages.error(request, "This taxi number is already registered.")

        elif taxi_type not in dict(Taxi.TAXI_TYPES):
            messages.error(request, "Please select a valid taxi type.")

        elif availability not in ['true', 'false']:
            messages.error(request, "Please select valid availability.")

        else:
            try:
                taxi_price = Decimal(price)

                if taxi_price <= 0:
                    raise ValueError

                assigned_driver = None

                if driver_id:
                    assigned_driver = Driver.objects.filter(id=driver_id).first()

                    if not assigned_driver:
                        messages.error(request, "Selected driver does not exist.")
                        return render(request, 'core/admin_edit_taxi.html', {
                            'taxi': taxi,
                            'drivers': drivers,
                            'taxi_types': Taxi.TAXI_TYPES,
                        })

                taxi.number = number
                taxi.taxi_type = taxi_type
                taxi.source = source
                taxi.destination = destination
                taxi.price = taxi_price
                taxi.availability = (availability == 'true')
                taxi.driver = assigned_driver

                taxi.save()

                messages.success(request, "Taxi details updated successfully!")
                return redirect('admin_taxi_list')

            except (InvalidOperation, ValueError):
                messages.error(request, "Please enter a valid positive price.")

    context = {
        'taxi': taxi,
        'drivers': drivers,
        'taxi_types': Taxi.TAXI_TYPES,
    }

    return render(request, 'core/admin_edit_taxi.html', context)



@login_required(login_url='admin_login')
def admin_delete_taxi(request, taxi_id):

    if not request.user.is_staff or not request.user.is_superuser:
        messages.error(request, "You are not authorized to access this page.")
        return redirect('admin_login')

    taxi = get_object_or_404(Taxi, id=taxi_id)

    if request.method == 'POST':
        taxi_number = taxi.number
        taxi.delete()

        messages.success(
            request,
            f"Taxi {taxi_number} deleted successfully!"
        )

    return redirect('admin_taxi_list')

@login_required(login_url='driver_login')
def driver_profile(request, driver_id):

    driver = get_object_or_404(
        Driver.objects.select_related('user'),
        id=driver_id
    )

    if driver.user != request.user:
        messages.error(request, "You are not authorized to view this profile.")
        return redirect('driver_dashboard')

    context = {
        'driver': driver,
    }

    return render(request, 'Driver/driver_profile.html', context)



@login_required(login_url='login')
def search_taxis(request):

    source = request.GET.get('source', '').strip()
    destination = request.GET.get('destination', '').strip()

    taxis = Taxi.objects.none()

    if source and destination:
        taxis = Taxi.objects.filter(
            source__icontains=source,
            destination__icontains=destination,
            availability=True
        ).select_related('driver__user')

    context = {
        'taxis': taxis,
        'source': source,
        'destination': destination,
        'searched': bool(source and destination),
    }

    return render(request, 'User/search_taxis.html', context)



@login_required(login_url='login')
def taxi_details(request, taxi_id):

    taxi = get_object_or_404(
        Taxi.objects.select_related('driver__user'),
        id=taxi_id
    )

    context = {
        'taxi': taxi,
    }

    return render(request, 'User/taxi_details.html', context)



@login_required(login_url='login')
def book_taxi(request, taxi_id):

    taxi = get_object_or_404(Taxi, id=taxi_id, availability=True)

    if request.method == 'POST':
        booking_date = request.POST.get('booking_date')
        booking_time = request.POST.get('booking_time')

        if not booking_date or not booking_time:
            messages.error(request, "Please select a booking date and time.")
            return redirect('book_taxi', taxi_id=taxi.id)

        Booking.objects.create(
            customer=request.user,
            taxi=taxi,
            booking_date=booking_date,
            booking_time=booking_time,
            status='Pending'
        )

        messages.success(request, "Your taxi booking request has been submitted successfully!")
        return redirect('user_dashboard')

    context = {
        'taxi': taxi,
    }

    return render(request, 'User/book_taxi.html', context)
