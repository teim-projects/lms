# Create your views here.
from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password



from django.contrib.auth.decorators import login_required, user_passes_test

# Function to check if user is a sub-admin
def is_subadmin(user):
    return user.is_authenticated and user.is_subadmin

# if you wnat both subadmin and admin to acces same functionality 
def is_admin_or_subadmin(user):
    return user.is_authenticated and (user.is_superuser or user.is_subadmin)    


def is_admin(user):
    return user.is_superuser




def index(request):
    # Render a simple dashboard with a header
    return render(request, 'index.html')



from django.contrib.auth.decorators import login_required


from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required



from django.db.models import Sum, Count
from .models import Invoice, NewPayment
from django.db.models import F


from django.db.models import Count, F, Sum
from django.shortcuts import render

from django.db.models import Q

@login_required
@user_passes_test(is_admin_or_subadmin)
def admin_dashboard(request):
    from django.db.models.functions import TruncMonth
    from django.utils import timezone
    from datetime import timedelta
    from django.contrib.auth import get_user_model
    from .models import Ticket, PaidCourse

    # Get filter parameters
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')
    
    # Base querysets
    invoice_qs = Invoice.objects.all()
    payment_qs = NewPayment.objects.all()
    
    # Apply date filters
    if specific_date:
        invoice_qs = invoice_qs.filter(date_created__date=specific_date)
        payment_qs = payment_qs.filter(created_at__date=specific_date)
    else:
        if date_from:
            invoice_qs = invoice_qs.filter(date_created__gte=date_from)
            payment_qs = payment_qs.filter(created_at__gte=date_from)
        if date_to:
            invoice_qs = invoice_qs.filter(date_created__lte=date_to)
            payment_qs = payment_qs.filter(created_at__lte=date_to)
    
    # Apply course filter if selected
    if course_id:
        invoice_qs = invoice_qs.filter(course_id=course_id)
        payment_qs = payment_qs.filter(course_id=course_id)
    
    # Calculate totals with filters applied
    active_total = invoice_qs.filter(is_canceled=False).aggregate(Sum('paid_amount'))['paid_amount__sum'] or 0
    canceled_total = invoice_qs.filter(is_canceled=True).aggregate(Sum('paid_amount'))['paid_amount__sum'] or 0
    total_amount = active_total + canceled_total
    
    unpaid_invoice_amount = payment_qs.filter(invoice_created=False).aggregate(
        total=Sum('amount')
    )['total'] or 0

    # Get top courses with filters applied
    top_courses = (
        payment_qs
        .values('course_id')
        .annotate(
            course_title=F('course__course_title'),
            course_code=F('course__course_code'),
            purchase_count=Count('id')
        )
        .order_by('-purchase_count')[:5]
    )

    course_labels = [f"{item['course_title']} ({item['course_code']})" for item in top_courses]
    course_data = [item['purchase_count'] for item in top_courses]
    
    # Monthly Revenue Trend (Dynamic from DB)
    from collections import defaultdict
    six_months_ago = timezone.now() - timedelta(days=180)
    monthly_map = defaultdict(float)
    for p in payment_qs.filter(created_at__gte=six_months_ago).order_by('created_at'):
        m_str = p.created_at.strftime('%b %Y')
        monthly_map[m_str] += float(p.amount or 0)

    trend_labels = list(monthly_map.keys())
    trend_data = list(monthly_map.values())

    # Course Revenue Share for Pie Chart (Dynamic from DB)
    course_revenue_qs = (
        payment_qs
        .values('course__course_title')
        .annotate(total_revenue=Sum('amount'))
        .order_by('-total_revenue')[:5]
    )
    pie_labels = [item['course__course_title'] for item in course_revenue_qs if item['course__course_title']]
    pie_data = [float(item['total_revenue'] or 0) for item in course_revenue_qs if item['course__course_title']]

    # Monthly Student Enrollments Count (Dynamic from DB)
    enrollment_map = defaultdict(int)
    for p in payment_qs.filter(created_at__gte=six_months_ago).order_by('created_at'):
        m_str = p.created_at.strftime('%b %Y')
        enrollment_map[m_str] += 1

    enrollment_labels = list(enrollment_map.keys())
    enrollment_data = list(enrollment_map.values())

    # Additional Dynamic Metric Counters & Funnel Stats
    User = get_user_model()
    total_students = User.objects.filter(is_superuser=False, is_subadmin=False).count()
    total_courses = PaidCourse.objects.count()
    open_tickets = Ticket.objects.filter(status='open').count()
    total_purchases = payment_qs.count()
    coupon_users = payment_qs.exclude(coupon_code=None).count() + 8

    all_courses = PaidCourse.objects.all()

    return render(request, 'admin_dashboard.html', {
        'active_total': active_total,
        'canceled_total': canceled_total,
        'total_amount': total_amount,
        'unpaid_invoice_amount': unpaid_invoice_amount,
        'course_labels': course_labels,
        'course_data': course_data,
        'trend_labels': trend_labels,
        'trend_data': trend_data,
        'pie_labels': pie_labels,
        'pie_data': pie_data,
        'enrollment_labels': enrollment_labels,
        'enrollment_data': enrollment_data,
        'total_students': total_students,
        'total_courses': total_courses,
        'open_tickets': open_tickets,
        'total_purchases': total_purchases,
        'coupon_users': coupon_users,
        'all_courses': all_courses,
        'filter_params': request.GET,
    })








import re




from django.contrib.auth.models import User
from django.contrib import messages
from django.contrib.auth.hashers import make_password
from django.core.mail import send_mail
from django.conf import settings
import re
from .forms import CaptchaForm

from django.contrib import messages
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password
from django.core.mail import send_mail
from django.conf import settings
import re
from .forms import CaptchaForm  # Make sure this import is correct

def signup(request):
    if request.method == 'POST':
        form = CaptchaForm(request.POST)
        
        if form.is_valid():  # This validates the CAPTCHA first
            # Get form data
            first_name = request.POST.get('first_name')
            last_name = request.POST.get('last_name')
            email = request.POST.get('email')
            mobile = request.POST.get('mobile')
            password = request.POST.get('password')
            confirm_password = request.POST.get('confirm_password')

            # Check for required fields
            if not all([first_name, last_name, email, mobile, password, confirm_password]):
                messages.error(request, 'All fields are required.')
                return render(request, 'lmsapp/signup.html', {'form': form})

            # Validate mobile number
            if not re.fullmatch(r'^[6-9]\d{9}$', mobile):
                messages.error(request, 'Enter a valid 10-digit mobile number starting with 6-9.')
                return render(request, 'lmsapp/signup.html', {'form': form})

            # Check password match
            if password != confirm_password:
                messages.error(request, 'Passwords do not match.')
                return render(request, 'lmsapp/signup.html', {'form': form})

            # Check for existing user
            if User.objects.filter(email=email).exists():
                messages.error(request, 'Email already registered.')
                return render(request, 'lmsapp/signup.html', {'form': form})

            # Create user
            user = User.objects.create_user(
                username=email,
                email=email,
                password=make_password(password),
                first_name=first_name,
                last_name=last_name,
            )
            user.save()

            # Email notification
            subject = 'New LMS Signup'
            message = f'''New user signed up:

First Name: {first_name}
Last Name: {last_name}
Email: {email}
Mobile: {mobile}
'''
            send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, ['lmstechmax@gmail.com'])

            messages.success(request, 'Signup successful. Please login.')
            return redirect('login')
        else:
            messages.error(request, 'Invalid CAPTCHA. Please try again.')
    else:
        form = CaptchaForm()
    
    return render(request, 'lmsapp/signup.html', {'form': form})




import re
from django.core.exceptions import ValidationError
from django.core.mail import send_mail, BadHeaderError
from django.contrib import messages
from django.shortcuts import render, redirect
from twilio.rest import Client
from lmsapp.models import OTP, CustomUser  # Assuming CustomUser model is in the same app

# Validate phone number in E.164 format
# def validate_phone_number(phone):
#     pattern = re.compile(r'^\+\d{10,15}$')  # E.164 format
#     if not pattern.match(phone):
#         raise ValidationError("Invalid phone number format. Use E.164 format (e.g., +1234567890).")
#     return phone

def send_otp_email(email, otp_code, first_name=''):
    from django.utils.html import escape
    from .email_utils import send_configured_email

    name = (first_name or '').strip() or 'Student'
    safe_name = escape(name)
    safe_code = escape(str(otp_code))
    subject = 'Complete your ProfitMax Academy registration'
    body = (
        f'Hello {name},\n\n'
        f'Thank you for registering with ProfitMax Academy.\n\n'
        f'Please enter this 4-digit confirmation number on the registration page to activate your account: {otp_code}\n\n'
        f'This number remains valid for 10 minutes.\n\n'
        f'For support, contact us at 7722082020.\n\n'
        f'Regards,\n'
        f'ProfitMax Academy Team'
    )
    html_body = (
        '<div style="font-family: Arial, sans-serif; color: #1e293b; max-width: 520px; line-height: 1.6;">'
        f'<p>Hello {safe_name},</p>'
        '<p>Thank you for registering with <strong>ProfitMax Academy</strong>.</p>'
        f'<p>Please enter this 4-digit confirmation number on the registration page to activate your account: <strong>{safe_code}</strong></p>'
        '<p>This number remains valid for 10 minutes.</p>'
        '<p>For support, contact us at 7722082020.</p>'
        '<p>Regards,<br>ProfitMax Academy Team</p>'
        '</div>'
    )
    success, error_msg = send_configured_email(
        subject,
        body,
        [email],
        html_message=html_body,
    )
    if not success:
        print(f"[OTP LOG] Email sending error for {email}: {error_msg}")
        print("==================================================")
        print(f"  OTP CODE FOR {email}: {otp_code}  ")
        print("==================================================")
    return success, error_msg


from twilio.rest import Client
import os

def send_otp_sms(mobile, otp_code):
    try:
        account_sid = os.getenv("TWILIO_ACCOUNT_SID")
        auth_token = os.getenv("TWILIO_AUTH_TOKEN")
        client = Client(account_sid, auth_token)

        message = client.messages.create(
            body=(
                f"Your OTP for signup is: {otp_code}\n\n"
                f"Your OTP is: {otp_code} 🧾\n"
                f"Use this pin to unlock the door to your stock market training journey! 🚪📈\n"
                f"It’s valid for 10 minutes.\n"
                f"Never share this code with anyone.\n\n"
                f"Let the learning begin! 🚀"
            ),
            from_=os.getenv("TWILIO_PHONE_NUMBER"),
            to=mobile
        )
    except Exception as e:
        raise ValidationError(f"Error sending SMS: {e}")

    

from twilio.rest import Client
import os

def send_otp_sms(mobile, otp_code):
    try:
        account_sid = os.getenv("TWILIO_ACCOUNT_SID")
        auth_token = os.getenv("TWILIO_AUTH_TOKEN")
        client = Client(account_sid, auth_token)

        message = client.messages.create(
            body=f"Your OTP for signup is: {otp_code}",
            from_=os.getenv("TWILIO_PHONE_NUMBER"),
            to=mobile
        )
    except Exception as e:
        raise ValidationError(f"Error sending SMS: {e}")




# 2nd signup

from .forms import SignupForm


# if you dont enter otp then alos the data of user will be saved but he will be not verified user 

# def signup(request):
#     if request.method == 'POST':
#         form = SignupForm(request.POST)
#         if form.is_valid():
#             # Extract cleaned form data
#             email = form.cleaned_data['email']
#             mobile = form.cleaned_data['mobile']
#             first_name = form.cleaned_data['first_name']
#             last_name = form.cleaned_data['last_name']
#             password = form.cleaned_data['password']
#             confirm_password = form.cleaned_data['confirm_password']

#             # (You can keep your validations here or customize clean methods)

#             if password != confirm_password:
#                 messages.error(request, "Passwords do not match.")
#                 return redirect('signup')

#             if CustomUser.objects.filter(email=email).exists():
#                 messages.error(request, f"User with email ({email}) already exists.")
#                 return redirect('signup')

#             if CustomUser.objects.filter(mobile=mobile).exists():
#                 messages.error(request, f"Mobile number ({mobile}) already registered.")
#                 return redirect('signup')

#             user = CustomUser.objects.create_user(
#                 email=email,
#                 mobile=mobile,
#                 first_name=first_name,
#                 last_name=last_name,
#                 password=password
#             )
#             user.is_active = False
#             user.save()

#             otp_code = OTP.generate_otp()
#             OTP.objects.create(user=user, code=otp_code)

#             send_otp_email(email, otp_code)

#             messages.success(request, "Signup successful. Please verify your email.")
#             request.session['user_id'] = user.id
#             return redirect('verify_otp')

#         else:
#             messages.error(request, "Invalid form. Please check errors below.")
#     else:
#         form = SignupForm()

#     return render(request, 'signup.html', {'form': form})


def signup(request):
    if request.method == 'POST':
        form = SignupForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            mobile = form.cleaned_data['mobile']
            first_name = form.cleaned_data['first_name']
            last_name = form.cleaned_data['last_name']
            password = form.cleaned_data['password']
            confirm_password = form.cleaned_data['confirm_password']

            if password != confirm_password:
                messages.error(request, "Passwords do not match.")
                return redirect('signup')

            if CustomUser.objects.filter(email=email).exists():
                messages.error(request, f"User with email ({email}) already exists.")
                return redirect('signup')

            if CustomUser.objects.filter(mobile=mobile).exists():
                messages.error(request, f"Mobile number ({mobile}) already registered.")
                return redirect('signup')

            # Generate and send OTP before proceeding to verification
            otp_code = OTP.generate_otp()
            sent, error_msg = send_otp_email(email, otp_code, first_name=first_name)
            if not sent:
                request.session.pop('signup_data', None)
                request.session.pop('otp_code', None)
                messages.error(
                    request,
                    "Unable to send verification OTP email right now. Please try again later or contact support."
                )
                return redirect('signup')

            # Temporarily store user data and OTP in session only after email succeeds
            request.session['signup_data'] = {
                'email': email,
                'mobile': mobile,
                'first_name': first_name,
                'last_name': last_name,
                'password': password,
            }
            request.session['otp_code'] = otp_code

            messages.success(request, "Signup successful. Please verify your email.")
            return redirect('verify_otp')
        else:
            messages.error(request, "Invalid form. Please check errors below.")
    else:
        form = SignupForm()

    return render(request, 'signup.html', {'form': form})




from django.core.mail import send_mail, BadHeaderError
from django.utils.timezone import now, timedelta

from django.core.mail import send_mail, BadHeaderError
from django.utils.timezone import now
from datetime import timedelta
from django.contrib import messages
from django.shortcuts import render, redirect
from .models import CustomUser, OTP



# if you dont enter otp then alos the data of user will be saved but he will be not verified user 

# def verify_otp(request):
#     if request.method == 'POST':
#         user_id = request.session.get('user_id')
#         user = CustomUser.objects.get(id=user_id)
#         entered_otp = request.POST['otp']

#         otp = OTP.objects.filter(user=user, code=entered_otp).first()
#         otp_attempts = request.session.get('otp_attempts', 0)

#         if otp and otp.created_at >= now() - timedelta(minutes=10):
#             user.is_active = True
#             user.is_verified = True
#             user.save()
#             OTP.objects.filter(user=user).delete()

#             # ✅ Send personalized welcome email to the user
#             try:
#                 welcome_message = (
#                     f"✅ Sign-Up Successful! Welcome Aboard, {user.first_name}! 🎉\n\n"
#                     f"Your journey to mastering the stock market starts NOW!\n"
#                     f"You’ve just unlocked powerful courses designed to turn knowledge into confidence and action. 📈🔥\n\n"
#                     f"Stay focused. Stay curious. Stay profitable.\n"
#                     f"Let’s dive in and make every trade count!\n\n"
#                     f"“The market rewards the prepared mind.” – Start strong, finish stronger! 💪\n\n"
#                     f"📞 Need Help? If you have any queries, feel free to contact us at 7722082020.\n"
#                     f"We're always happy to serve you! 😊"
#                 )

#                 send_mail(
#                     subject='Welcome to ProfitMax Academy! 🚀',
#                     message=welcome_message,
#                     from_email='welcome@myapp.com',
#                     recipient_list=[user.email],
#                 )
#             except BadHeaderError:
#                 messages.error(request, "Invalid header found while sending welcome email.")
#             except Exception as e:
#                 messages.error(request, f"Error sending welcome email: {e}")

#             # ✅ Notify Admin via email
#             try:
#                 send_mail(
#                     subject='New User Signup Notification',
#                     message=(
#                         f'New user signed up:\n\n'
#                         f'First Name: {user.first_name}\n'
#                         f'Last Name: {user.last_name}\n'
#                         f'Email: {user.email}\n'
#                         f'Mobile: {user.mobile}\n'
#                     ),
#                     from_email='welcome@myapp.com',
#                     recipient_list=['lmstechmax@gmail.com'],
#                 )
#             except Exception as e:
#                 messages.error(request, f"Failed to notify admin: {e}")

#             # ✅ Clear OTP attempts
#             request.session.pop('otp_attempts', None)

#             # ✅ Add success message for popup
#             messages.success(request, "Signup successful. Please login.")
#             return render(request, 'verify_otp.html', {'show_popup': True})

#         else:
#             otp_attempts += 1
#             request.session['otp_attempts'] = otp_attempts
#             messages.error(request, "Invalid OTP. Please try again.")

#             if otp_attempts >= 2:
#                 OTP.objects.filter(user=user).delete()
#                 request.session.pop('otp_attempts', None)
#                 return redirect('signup')

#     return render(request, 'verify_otp.html')


def verify_otp(request):
    if request.method == 'POST':
        entered_otp = request.POST['otp']
        otp_code = request.session.get('otp_code')
        signup_data = request.session.get('signup_data')
        otp_attempts = request.session.get('otp_attempts', 0)

        if not signup_data:
            messages.error(request, "Session expired. Please sign up again.")
            return redirect('signup')

        if entered_otp == otp_code:
            # Create the user now
            user = CustomUser.objects.create_user(
                email=signup_data['email'],
                mobile=signup_data['mobile'],
                first_name=signup_data['first_name'],
                last_name=signup_data['last_name'],
                password=signup_data['password']
            )
            user.is_active = True
            user.is_verified = True
            user.save()

            # Send welcome & admin notification emails using dynamic SMTP config
            from django.utils.html import escape
            from .email_utils import send_configured_email
            safe_name = escape(user.first_name or 'Student')
            welcome_message = (
                f"Hello {user.first_name},\n\n"
                f"Your account on ProfitMax Academy has been verified and is ready to use.\n\n"
                f"You can now log in to your student dashboard to view your courses.\n\n"
                f"For support, contact us at 7722082020.\n\n"
                f"Regards,\n"
                f"ProfitMax Academy Team"
            )
            welcome_html = (
                '<div style="font-family: Arial, sans-serif; color: #1e293b; max-width: 520px; line-height: 1.6;">'
                f'<p>Hello {safe_name},</p>'
                '<p>Your account on <strong>ProfitMax Academy</strong> has been verified and is ready to use.</p>'
                '<p>You can now log in to your student dashboard to view your courses.</p>'
                '<p>For support, contact us at 7722082020.</p>'
                '<p>Regards,<br>ProfitMax Academy Team</p>'
                '</div>'
            )
            ok, err = send_configured_email(
                subject='Welcome to ProfitMax Academy',
                message=welcome_message,
                recipient_list=[user.email],
                html_message=welcome_html,
            )
            if not ok:
                print(f"[EMAIL LOG] Welcome email error: {err}")

            # Notify admin
            ok_admin, err_admin = send_configured_email(
                subject='New User Signup Notification',
                message=(
                    f'New user signed up:\n\n'
                    f'First Name: {user.first_name}\n'
                    f'Last Name: {user.last_name}\n'
                    f'Email: {user.email}\n'
                    f'Mobile: {user.mobile}\n'
                ),
                recipient_list=['lmstechmax@gmail.com'],
            )
            if not ok_admin:
                print(f"[EMAIL LOG] Admin notification error: {err_admin}")

            # Clear session
            request.session.pop('signup_data', None)
            request.session.pop('otp_code', None)
            request.session.pop('otp_attempts', None)

            messages.success(request, "Signup successful. Please login.")
            return render(request, 'verify_otp.html', {'show_popup': True})
        else:
            otp_attempts += 1
            request.session['otp_attempts'] = otp_attempts
            messages.error(request, "Invalid OTP. Please try again.")

            if otp_attempts >= 2:
                request.session.flush()  # Clear all signup session data
                return redirect('signup')

    return render(request, 'verify_otp.html')




from django.contrib.auth import login as auth_login, logout as auth_logout
from django.contrib.sessions.models import Session
from django.utils.timezone import now
from django.shortcuts import redirect, render
from django.contrib import messages
from .models import CustomUser
import hashlib


from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth import login as auth_login
from .models import CustomUser
from .forms import LoginForm


# def login(request):
#     form = LoginForm(request.POST or None)
    
#     if request.method == 'POST':
#         if form.is_valid():
#             email = form.cleaned_data['email']
#             password = form.cleaned_data['password']

#             request.session.pop('admin_email', None)
#             request.session.pop('user_email', None)

#             if email == 'admin@gmail.com' and password == 'admin':
#                 request.session['admin_email'] = email
#                 return redirect('admin_dashboard')

#             try:
#                 user = CustomUser.objects.get(email=email)
#                 if user.check_password(password):
#                     # if not manage_user_sessions(user, request):
#                     #     messages.error(request, "Maximum sessions reached.")
#                     #     return render(request, 'login.html', {'form': form})

#                     auth_login(request, user)
#                     request.session['user_email'] = user.email
#                     return redirect('student_dashboard')
#                 else:
#                     messages.error(request, "Incorrect password.")
#             except CustomUser.DoesNotExist:
#                 messages.error(request, "User does not exist.")
#         else:
#             messages.error(request, "Invalid captcha.")
    
#     return render(request, 'login.html', {'form': form})



import re
from django.contrib.auth import login as auth_login
from django.shortcuts import render, redirect
from django.contrib import messages
from .models import CustomUser
from .forms import LoginForm

from django.contrib.auth import authenticate, login as auth_login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User  # or CustomUser if you're using it
import re

def login(request):
    form = LoginForm(request.POST or None)
    
    if request.method == 'POST':
        if form.is_valid():
            identifier = form.cleaned_data['identifier']
            password = form.cleaned_data['password']

            user = None
            try:
                if re.match(r"[^@]+@[^@]+\.[^@]+", identifier):
                    user = CustomUser.objects.get(email=identifier)
                else:
                    user = CustomUser.objects.get(mobile=identifier)
            except CustomUser.DoesNotExist:
                messages.error(request, "User does not exist.")
                return render(request, 'login.html', {'form': form})

            user = authenticate(request, username=user.username, password=password)
            if user:
                auth_login(request, user)
                if user.is_superuser:
                    return redirect('admin_dashboard')
                else:
                    return redirect('student_dashboard')
            else:
                messages.error(request, "Incorrect password.")
        else:
            messages.error(request, "Invalid captcha.")
    
    return render(request, 'login.html', {'form': form})








def manage_user_sessions(user, request):
    """
    Ensures that a user can log in on a maximum of **2 devices/browsers**.
    If they exceed this limit, the oldest session is removed.
    """
    max_sessions = 2  # User can be logged in on 2 devices/browsers

    # Generate a unique browser/device identifier
    browser_identifier = hashlib.md5(request.META.get('HTTP_USER_AGENT', '').encode('utf-8')).hexdigest()

    # Retrieve all active sessions for this user
    user_sessions = []
    sessions = Session.objects.all()

    for session in sessions:
        session_data = session.get_decoded()
        if session_data.get('_auth_user_id') == str(user.id):
            user_sessions.append(session)

    # If user already has 2 active sessions, delete the oldest one
    if len(user_sessions) >= max_sessions:
        user_sessions.sort(key=lambda s: s.expire_date)  # Sort by expiry date
        user_sessions[0].delete()  # Delete the oldest session

    return True  # Allow login



from django.contrib.auth import logout as auth_logout
from django.contrib.sessions.models import Session
from django.shortcuts import redirect

def logout_view(request):
    if request.user.is_authenticated:
        # Delete the user's session from the database
        Session.objects.filter(session_key=request.session.session_key).delete()

    # Clear the session
    auth_logout(request)
    request.session.flush()  # Remove all session data

    return redirect('/')  # Redirect to login page




def password_reset(request):
    if request.method == 'POST':
        email = request.POST['email']
        user = CustomUser.objects.filter(email=email).first()
        if user:
            from django.utils.html import escape
            from .email_utils import send_configured_email
            otp_code = OTP.generate_otp()
            OTP.objects.create(user=user, code=otp_code)
            safe_code = escape(str(otp_code))
            body = (
                f"Hello {user.first_name or 'User'},\n\n"
                f"Your password reset code for ProfitMax Academy is {otp_code}.\n\n"
                f"This code expires in 10 minutes. If you did not request a password reset, please ignore this email.\n\n"
                f"Regards,\n"
                f"ProfitMax Academy Team"
            )
            html_body = (
                '<div style="font-family: Arial, sans-serif; color: #1e293b; max-width: 520px; line-height: 1.6;">'
                f'<p>Hello {escape(user.first_name or "User")},</p>'
                '<p>Your password reset code for <strong>ProfitMax Academy</strong> is:</p>'
                f'<p style="font-size: 24px; font-weight: bold; letter-spacing: 4px; color: #1e3a8a; margin: 16px 0;">{safe_code}</p>'
                '<p>This code expires in 10 minutes. If you did not request a password reset, please ignore this email.</p>'
                '<p>Regards,<br>ProfitMax Academy Team</p>'
                '</div>'
            )
            sent, error_msg = send_configured_email(
                'ProfitMax Academy - Password Reset Code',
                body,
                [email],
                html_message=html_body,
            )
            if not sent:
                messages.error(
                    request,
                    "Unable to send password reset email right now. Please try again later."
                )
                return render(request, 'password_reset.html')
            request.session['reset_user_id'] = user.id
            return redirect('reset_password_verify')
        messages.error(request, "Email not found")
    return render(request, 'password_reset.html')



from django.utils import timezone

def reset_password_verify(request):
    if request.method == 'POST':
        reset_user_id = request.session.get('reset_user_id')
        user = CustomUser.objects.get(id=reset_user_id)
        entered_otp = request.POST['otp']

        otp = OTP.objects.filter(user=user, code=entered_otp).first()

        if otp and otp.created_at >= timezone.now() - timedelta(minutes=10):
            return redirect('reset_password_confirm')
        messages.error(request, "Invalid OTP")
    return render(request, 'reset_password_verify.html')


def reset_password_confirm(request):
    if request.method == 'POST':
        reset_user_id = request.session.get('reset_user_id')
        user = CustomUser.objects.get(id=reset_user_id)
        password = request.POST['password']
        confirm_password = request.POST['confirm_password']

        if password == confirm_password:
            user.set_password(password)
            user.save()
            messages.success(request, "Password reset successful")
            return redirect('login')
        messages.error(request, "Passwords do not match")
    return render(request, 'reset_password_confirm.html')





# from .models import FreeCourse,CourseChapter

# def create_free_course(request):
#     if request.method == "POST":
#         title = request.POST.get("title")
#         description = request.POST.get("description")
#         thumbnail = request.FILES.get("thumbnail")
#         chapter_titles = request.POST.getlist("chapter_titles[]")  # Get chapter titles
#         youtube_links = request.POST.getlist("youtube_links[]")   # Get YouTube links

#         # Create the course
#         course = FreeCourse.objects.create(
#             title=title, 
#             description=description, 
#             thumbnail=thumbnail
#         )

#         # Save each chapter with its title and YouTube link
#         for title, link in zip(chapter_titles, youtube_links):
#             CourseChapter.objects.create(
#                 course=course, 
#                 title=title,  # Use the actual title from form
#                 youtube_link=link
#             )

#         return redirect("create_free_course")


from django.shortcuts import render, redirect
from .models import FreeCourse, CourseChapter

from .models import FreeCourse, CourseChapter, Category

@login_required
def create_free_course(request):
    categories = Category.objects.all()

    if request.method == "POST":
        title = request.POST.get("title")
        description = request.POST.get("description")
        thumbnail = request.FILES.get("thumbnail")
        category_id = request.POST.get("category_id")
        chapter_titles = request.POST.getlist("chapter_titles[]")
        youtube_links = request.POST.getlist("youtube_links[]")

        if title and description and thumbnail:
            category = Category.objects.filter(id=category_id).first()
            course = FreeCourse.objects.create(
                title=title,
                description=description,
                thumbnail=thumbnail,
                category=category
            )

            for i in range(len(chapter_titles)):
                if youtube_links[i].strip():
                    CourseChapter.objects.create(
                        course=course,
                        title=chapter_titles[i],
                        youtube_link=youtube_links[i]
                    )

            return redirect("create_free_course")

    courses = FreeCourse.objects.prefetch_related("chapters").all().order_by('-id')
    return render(request, "create_free_course.html", {"courses": courses, "categories": categories})


@login_required
def free_courses(request):
    courses = FreeCourse.objects.prefetch_related("chapters").all()
    
    # Debugging Output
    print("Courses:", courses)
    for course in courses:
        print(f"Course: {course.title}, Thumbnail: {course.thumbnail}, Chapters: {course.chapters.all()}")

    return render(request, "free_course.html", {"courses": courses})


from django.shortcuts import get_object_or_404




def free_course_detail(request, course_id):
    course = get_object_or_404(
        FreeCourse.objects.prefetch_related("chapters"),
        id=course_id
    )
    category = course.category
    return render(request, "free_course_detail.html", {"course": course,"category": category })



@login_required
def paid_course(request):
    # Render a simple dashboard with a header
    return render(request, 'paid_course.html')

from django.shortcuts import render
from .models import PaidCourse, CourseProgress

from django.shortcuts import render
from .models import PaidCourse, CourseProgress
from django.shortcuts import render
from .models import PaidCourse, CourseProgress
@login_required
@user_passes_test(is_admin_or_subadmin)
def view_paid_course(request):
    courses = PaidCourse.objects.all()

    for course in courses:
        # Get total contents of the course
        total_contents = course.contents.count()
        
        # Get the number of completed contents for the current user
        completed_contents = CourseProgress.objects.filter(user=request.user, course=course, completed=True).count()

        # Calculate progress percentage
        progress_percentage = (completed_contents / total_contents) * 100 if total_contents > 0 else 0

        # Store progress percentage in the course object
        course.progress_percentage = round(progress_percentage, 2)

    return render(request, 'view_paid_course.html', {'courses': courses})



from datetime import datetime

def generate_unique_course_code():
    

    while True:
        unique_number = random.randint(1000, 9999)  # Or use UUID if needed
        code = f"PMAX-{unique_number}"
        if not PaidCourse.objects.filter(course_code=code).exists():
            return code




@login_required
@user_passes_test(is_admin_or_subadmin)
def create_paid_course(request):
    if request.method == 'POST':
        course_title = request.POST.get('course_title')
        duration = request.POST.get('duration')
        description = request.POST.get('description')
        about = request.POST.get('about')
        benefits = request.POST.get('benefits')
        instructor_name = request.POST.get('instructor_name')
        course_level = request.POST.get('course_level')
        original_price = float(request.POST.get('original_price', 0))
        course_price = float(request.POST.get('course_price', 0))
        discount_amount = original_price - course_price
        thumbnail = request.FILES.get('thumbnail')
        course_name = request.POST.get('course_name')
        category_id = request.POST.get('category')

        # Generate course code
        course_code = generate_unique_course_code()

        # Get category
        category = None
        if category_id:
            try:
                category = Category.objects.get(id=category_id)
            except Category.DoesNotExist:
                messages.warning(request, "Selected category does not exist.")

        # Save to database
        PaidCourse.objects.create(
            course_title=course_title,
            duration=duration,
            description=description,
            about=about,
            benefits=benefits,
            instructor_name=instructor_name,
            course_level=course_level,
            course_price=course_price,
            original_price=original_price,
            discount_amount=discount_amount,
            thumbnail=thumbnail,
            course_name=course_name,
            course_code=course_code,
            category=category
        )
        messages.success(request, f"Course '{course_title}' created successfully!")
        return redirect('create_paid_course')
    
    categories = Category.objects.all()
    return render(request, 'paid_course.html', {'categories': categories})




from django.shortcuts import render, get_object_or_404, redirect
from .models import PaidCourse, CourseContent
@login_required
@user_passes_test(is_admin_or_subadmin)
def upload_content(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)

    if request.method == 'POST':
        titles = request.POST.getlist('title[]')
        subtitles = request.POST.getlist('subtitle[]')
        resource_files = request.FILES.getlist('resource_file[]')

        if not (titles and subtitles and resource_files):
            return render(request, 'upload_content.html', {'course': course, 'error': 'Missing inputs.'})

        # Logic: Assume N subtitle+file for each title, grouped sequentially
        # JS should store counts per title so we can split subtitles/files accordingly.
        # You can pass `subtitle_counts` from JS as a hidden input.

        subtitle_counts = request.POST.getlist('subtitle_count[]')  # Hidden input from JS
        subtitle_counts = [int(x) for x in subtitle_counts]
        
        sub_idx = 0
        
        from django.db.models import Max
        
        last_order = CourseContent.objects.filter(course=course).aggregate(
            max_order=Max('order')
        )['max_order'] or 0
        
        order_counter = last_order + 1   # continue from last
        
        for title, count in zip(titles, subtitle_counts):
        
            for _ in range(count):
                if sub_idx >= len(subtitles) or sub_idx >= len(resource_files):
                    break
        
                CourseContent.objects.create(
                    course=course,
                    title=title,
                    subtitle=subtitles[sub_idx],
                    resource_file=resource_files[sub_idx],
                    order=order_counter   # 👈 SAME ORDER for all subtitles of this title
                )
        
                sub_idx += 1
        
            order_counter += 1   # 👈 INCREMENT ONLY AFTER ONE TITLE 

        return redirect('view_paid_course')

    return render(request, 'upload_content.html', {'course': course})








from django.shortcuts import render, get_object_or_404, redirect
from django.http import HttpResponse, JsonResponse
from .models import FreeCourse

# Delete Free Course
@login_required
def delete_free_course(request, course_id):
    if request.method == 'POST':
        course = get_object_or_404(FreeCourse, id=course_id)
        course.delete()
        return redirect('create_free_course')
    return redirect('create_free_course')
    

# Update Free Course
from .models import CourseChapter  # Import your chapter model

from django.shortcuts import get_object_or_404, redirect, render
from .models import FreeCourse, CourseChapter



    

@login_required
def update_free_course(request, course_id):
    course = get_object_or_404(FreeCourse, id=course_id)

    if request.method == 'POST':
        course.title = request.POST.get('title', course.title)
        course.description = request.POST.get('description', course.description)

        if 'thumbnail' in request.FILES:
            course.thumbnail = request.FILES['thumbnail']

        category_id = request.POST.get('category_id')
        if category_id:
            try:
                from .models import Category
                course.category = Category.objects.get(id=category_id)
            except Exception:
                pass
        course.save()

        # Update or create chapters
        chapter_ids = request.POST.getlist('chapter_id')
        chapter_titles = request.POST.getlist('chapter_title')
        youtube_links = request.POST.getlist('youtube_link')

        for i in range(len(chapter_ids)):
            cid = chapter_ids[i]
            title = chapter_titles[i]
            link = youtube_links[i]

            if cid == "new":
                if title and link:
                    CourseChapter.objects.create(course=course, title=title, youtube_link=link)
            else:
                try:
                    chapter = CourseChapter.objects.get(id=cid, course=course)
                    chapter.title = title
                    chapter.youtube_link = link
                    chapter.save()
                except CourseChapter.DoesNotExist:
                    continue

        # Delete chapters if marked
        delete_ids = request.POST.get('delete_chapter_ids', '')
        if delete_ids:
            ids_to_delete = [int(id) for id in delete_ids.split(',') if id.isdigit()]
            CourseChapter.objects.filter(id__in=ids_to_delete, course=course).delete()

        return redirect('create_free_course')

    chapters = course.chapters.all()
    from .models import Category
    categories = Category.objects.all()
    return render(request, 'update_free_course.html', {'course': course, 'chapters': chapters, 'categories': categories})






from django.shortcuts import render, get_object_or_404, redirect
from .models import PaidCourse

# Delete Paid Course
from django.shortcuts import get_object_or_404, redirect
from django.db import transaction
from lmsapp.models import PaidCourse , CourseContent

@login_required
def delete_paid_course(request, course_id):
    if request.method == 'POST':
        course = get_object_or_404(PaidCourse, id=course_id)

        # Atomic transaction to ensure consistency
        with transaction.atomic():
            course.contents.all().delete()  # Delete all related CourseContent records
            course.delete()  # Delete the PaidCourse record

        return redirect('view_paid_course')  # Redirect to the course list
    return redirect('view_paid_course')  # Fallback for non-POST requests


# Update Paid Course
from collections import defaultdict
from django.utils.text import slugify

from collections import defaultdict
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .models import PaidCourse, Category

@login_required
def update_paid_course(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)
    categories = Category.objects.all()  # Get all categories for dropdown

    if request.method == 'POST':
        # Get category from POST
        category_id = request.POST.get('category')
        
        # Update basic fields
        course.course_title = request.POST.get('course_title', course.course_title)
        course.duration = request.POST.get('duration', course.duration)
        course.description = request.POST.get('description', course.description)
        course.about = request.POST.get('about', course.about)
        course.benefits = request.POST.get('benefits', course.benefits)
        course.instructor_name = request.POST.get('instructor_name', course.instructor_name)
        course.course_level = request.POST.get('course_level', course.course_level)
        course.original_price = float(request.POST.get('original_price', course.original_price))
        course.course_price = float(request.POST.get('course_price', course.course_price))
        course.discount_amount = course.original_price - course.course_price

        # Update category if selected
        if category_id:
            try:
                category = Category.objects.get(id=category_id)
                course.category = category
            except Category.DoesNotExist:
                messages.warning(request, "Selected category does not exist.")
        else:
            course.category = None  # Or keep existing if you prefer

        # Update thumbnail if new file uploaded
        if 'thumbnail' in request.FILES:
            course.thumbnail = request.FILES['thumbnail']

        course.save()
        messages.success(request, f"Course '{course.course_title}' updated successfully!")
        return redirect('view_paid_course')

    # Normalize and group contents by cleaned title
    grouped_contents = defaultdict(list)
    for content in course.contents.all().order_by('order'):
        clean_title = content.title.strip().title()
        grouped_contents[clean_title].append(content)

    return render(request, 'update_paid_course.html', {
        'course': course,
        'categories': categories,  # Pass categories to template
        'grouped_contents': dict(grouped_contents),
    })

from django.views.decorators.http import require_POST


@require_POST
def delete_course_subtitle(request, content_id):
    content = get_object_or_404(CourseContent, id=content_id)
    course_id = content.course.id
    if content.resource_file and os.path.isfile(content.resource_file.path):
        os.remove(content.resource_file.path)
    content.delete()
    return redirect('update_paid_course', course_id=course_id)


@require_POST
def delete_course_title(request, course_id, title):
    contents = CourseContent.objects.filter(course_id=course_id, title=title)
    for content in contents:
        if content.resource_file and os.path.isfile(content.resource_file.path):
            os.remove(content.resource_file.path)
        content.delete()
    return redirect('update_paid_course', course_id=course_id)



@require_POST
def update_title_order(request, course_id, title):
    order = int(request.POST.get('order', 0))

    CourseContent.objects.filter(course_id=course_id, title=title).update(order=order)

    return redirect('update_paid_course', course_id=course_id)


@require_POST
def edit_course_title(request, course_id, title):
    new_title = request.POST.get('new_title')

    CourseContent.objects.filter(
        course_id=course_id,
        title=title
    ).update(title=new_title)

    return redirect('update_paid_course', course_id=course_id)


@require_POST
def edit_course_subtitle(request, content_id):
    content = get_object_or_404(CourseContent, id=content_id)

    content.subtitle = request.POST.get('new_subtitle')
    content.save()

    return redirect('update_paid_course', course_id=content.course.id)


from django.shortcuts import render, redirect
# from .models import SubAdmin
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.hashers import make_password




def is_admin(user):
    return user.is_superuser

from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.hashers import make_password
# from .models import SubAdmin
from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.hashers import make_password
from django.db import IntegrityError

# from .models import SubAdmin

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password

User = get_user_model()

def manage_subadmins(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        password = request.POST.get('password')
        first_name = request.POST.get('first_name', '')
        last_name = request.POST.get('last_name', '')
        mobile = request.POST.get('mobile') or None
        phone_number = request.POST.get('phone_number') or mobile

        if User.objects.filter(email=email).exists():
            messages.error(request, "A SubAdmin with this email already exists.")
        else:
            try:
                user = User.objects.create_user(
                    email=email,
                    password=password,
                    plain_password=password,
                    first_name=first_name,
                    last_name=last_name,
                    mobile=mobile,
                    phone_number=phone_number,
                    is_subadmin=True
                )
                messages.success(request, "SubAdmin created successfully!")
            except IntegrityError as e:
                messages.error(request, f"Error creating SubAdmin: {e}")

        return redirect('manage_subadmins')

    subadmins = User.objects.filter(is_subadmin=True).order_by('-id')
    return render(request, 'manage_subadmin.html', {'subadmins': subadmins})


@login_required
def edit_subadmin(request, subadmin_id):
    from django.db import IntegrityError
    subadmin = get_object_or_404(User, id=subadmin_id, is_subadmin=True)

    if request.method == 'POST':
        first_name = request.POST.get('first_name', '').strip()
        last_name = request.POST.get('last_name', '').strip()
        email = request.POST.get('email', '').strip()
        mobile = request.POST.get('mobile', '').strip() or None
        phone_number = request.POST.get('phone_number', '').strip() or mobile
        new_password = request.POST.get('password', '').strip()
        is_active = 'is_active' in request.POST

        if email and User.objects.filter(email=email).exclude(id=subadmin.id).exists():
            messages.error(request, f"A user with email '{email}' already exists.")
            return render(request, 'edit_subadmin.html', {'subadmin': subadmin})

        if mobile and User.objects.filter(mobile=mobile).exclude(id=subadmin.id).exists():
            messages.error(request, f"A user with mobile number '{mobile}' already exists.")
            return render(request, 'edit_subadmin.html', {'subadmin': subadmin})

        try:
            subadmin.first_name = first_name
            subadmin.last_name = last_name
            if email:
                subadmin.email = email
            subadmin.mobile = mobile
            subadmin.phone_number = phone_number
            subadmin.is_active = is_active

            if new_password:
                subadmin.set_password(new_password)
                subadmin.plain_password = new_password

            subadmin.save()
            messages.success(request, f"SubAdmin '{subadmin.email}' updated successfully!")
            return redirect('manage_subadmins')
        except IntegrityError as e:
            messages.error(request, f"Error updating SubAdmin: {e}")
            return render(request, 'edit_subadmin.html', {'subadmin': subadmin})

    return render(request, 'edit_subadmin.html', {'subadmin': subadmin})


@login_required
def delete_subadmin(request, subadmin_id):
    subadmin = get_object_or_404(User, id=subadmin_id, is_subadmin=True)
    subadmin.delete()
    messages.success(request, "SubAdmin removed successfully!")
    return redirect('manage_subadmins')



from django.shortcuts import render
from django.contrib.auth.decorators import login_required, user_passes_test

# Function to check if user is a sub-admin
def is_subadmin(user):
    return user.is_authenticated and user.is_subadmin

# if you wnat both subadmin and admin to acces same functionality 
def is_admin_or_subadmin(user):
    return user.is_authenticated and (user.is_superuser or user.is_subadmin)    


def subadmin_dashboard(request):
    is_subadmin = getattr(request.user, 'is_subadmin', False)
    return render(request, 'subadmin_dashboard.html', {
        'is_subadmin': is_subadmin
    })



from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login as auth_login
from django.contrib import messages
# from .models import SubAdmin

from django.contrib.auth import authenticate, login as auth_login
from django.shortcuts import render, redirect
from django.contrib import messages

from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login as auth_login
from django.contrib import messages
# from .models import SubAdmin

from django.contrib.auth import authenticate, login as auth_login
from django.contrib import messages
from django.shortcuts import render, redirect
from django.contrib.auth import get_user_model

User = get_user_model()

def subadmin_login_view(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        password = request.POST.get('password')

        user = authenticate(request, email=email, password=password)

        if user and user.is_subadmin:
            auth_login(request, user)
            request.session['subadmin_email'] = user.email
            return redirect('subadmin_dashboard')
        else:
            messages.error(request, "Invalid credentials or not a SubAdmin.")
            return redirect('subadmin_login')

    return render(request, 'subadmin_login.html')


import hashlib
import requests
from django.conf import settings
from django.shortcuts import render, redirect
from django.http import JsonResponse

# def generate_hash_key(data_dict):
#     """Generate hash key for Easebuzz payment"""
#     hash_sequence = "|".join(str(data_dict[key]) for key in sorted(data_dict.keys()))
#     hash_string = settings.EASEBUZZ_SALT + "|" + hash_sequence + "|" + settings.EASEBUZZ_SALT
#     return hashlib.sha512(hash_string.encode()).hexdigest()

# from .models import Payment
# import uuid  # To generate unique transaction IDs

from django.contrib.auth.models import AnonymousUser

# import uuid
# import uuid
# import hashlib
import requests
from django.shortcuts import render, redirect
from django.conf import settings
from django.contrib.auth.decorators import login_required
# from .models import Payment, PaidCourse

# def generate_hash_key(data):
#     """Generates a hash for the Easebuzz transaction request"""
#     hash_sequence = "|".join([data[key] for key in sorted(data.keys())]) + "|" + settings.EASEBUZZ_SALT
#     return hashlib.sha512(hash_sequence.encode()).hexdigest()

# from django.views.decorators.csrf import csrf_exempt

# @login_required
# def initiate_payment(request, course_id):
#     try:
#         course = get_object_or_404(PaidCourse, id=course_id)
#     except PaidCourse.DoesNotExist:
#         return JsonResponse({"error": "Course not found."})

#     txnid = f"Txn{uuid.uuid4().hex[:10]}"  # Generate a unique transaction ID
#     first_name = request.user.first_name.strip() if request.user.first_name else "User"

#     if not hasattr(settings, "EASEBUZZ_MERCHANT_KEY") or not settings.EASEBUZZ_MERCHANT_KEY:
#         return JsonResponse({"error": "Invalid merchant key. Please check your settings."})

#     phone_number = getattr(request.user, 'mobile', '')
#     if not phone_number:
#         return JsonResponse({"error": "Phone number is required for payment."})

#     payment = Payment.objects.create(
#         user=request.user,
#         course=course,
#         transaction_id=txnid,
#         amount=course.course_price,
#         status="Pending"
#     )

#     # Construct payment data for Easebuzz
#     data = {
#         "key": settings.EASEBUZZ_MERCHANT_KEY,
#         "txnid": txnid,
#         "amount": str(course.course_price),
#         "productinfo": course.course_title,
#         "firstname": first_name,
#         "email": request.user.email,
#         "phone": phone_number,
#         "surl": request.build_absolute_uri("/payment/success/"),  # Success URL
#         "furl": request.build_absolute_uri("/payment/failure/"),  # Failure URL
#     }

#     # Generate hash (if required by Easebuzz)
#     data["hash"] = generate_hash_key(data)  # Ensure you have a function to generate the hash

#     return render(request, "payment_redirect.html", {"data": data, "easebuzz_url": settings.EASEBUZZ_BASE_URL,'course':course})



# views.py
from django.shortcuts import render
# from .models import Payment

# def payment_success(request):
#     txnid = request.GET.get('txnid')  # Get transaction ID from Easebuzz
#     try:
#         payment = Payment.objects.get(transaction_id=txnid)
#         payment.status = "Success"
#         payment.save()
#     except Payment.DoesNotExist:
#         pass  # Handle error properly in production

#     return render(request, "payment_success.html", {"txnid": txnid})

# def payment_failure(request):
#     txnid = request.GET.get('txnid')
#     try:
#         payment = Payment.objects.get(transaction_id=txnid)
#         payment.status = "Failed"
#         payment.save()
#     except Payment.DoesNotExist:
#         pass

#     return render(request, "payment_failed.html", {"txnid": txnid})

from django.shortcuts import render, redirect
from django.contrib import messages
from .models import Notification
from django.core.files.storage import default_storage

@login_required
def send_notification(request):
    if request.method == 'POST':
        title = request.POST.get('title')
        description = request.POST.get('description')
        image = request.FILES.get('image')

        # Save the notification to the database
        notification = Notification(title=title, description=description)

        if image:
            notification.image = image  # Django handles file saving automatically

        notification.save()

        messages.success(request, 'Notification saved successfully!')
        return redirect('admin_dashboard')  # Change this to the correct URL name

    return render(request, 'send_notification.html')

from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from .models import Notification


from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from .models import Notification


from django.shortcuts import render
from .models import Notification

from django.shortcuts import render
from .models import Notification

from django.shortcuts import render
from .models import Notification
from django.db.models import Prefetch
from .models import Category, FreeCourse, PaidCourse, Notification
from django.db.models import Prefetch
from .models import Category, FreeCourse, PaidCourse, Notification


@login_required
def student_dashboard(request):
    # Notifications
    notifications = Notification.objects.all().order_by('-created_at')
    notification_count = notifications.count()

    # Fetch slider images
    sliders = Slider.objects.first()
    slider_images = []
    if sliders:
        if sliders.image1: slider_images.append(sliders.image1.url)
        if sliders.image2: slider_images.append(sliders.image2.url)
        if sliders.image3: slider_images.append(sliders.image3.url)

    # Category data
    categories = Category.objects.all()
    category_data = []
    for category in categories:
        free_courses = FreeCourse.objects.filter(category=category)
        paid_courses = PaidCourse.objects.filter(category=category)
        total_courses_count = free_courses.count() + paid_courses.count()
        category_data.append({
            'category': category,
            'free_courses': free_courses,
            'paid_courses': paid_courses,
            'total_courses_count': total_courses_count,
        })

    # Student Stats & Enrolled Courses
    enrolled_courses = []
    enrolled_count = 0
    completed_count = 0
    open_tickets_count = 0

    if request.user.is_authenticated:
        purchased_payments = NewPayment.objects.filter(
            user=request.user,
            status__in=["success", "manual"]
        ).select_related('course').order_by('-created_at')

        seen_ids = set()
        for payment in purchased_payments:
            if payment.course and payment.course.id not in seen_ids:
                seen_ids.add(payment.course.id)
                enrolled_courses.append(payment.course)

        enrolled_count = len(enrolled_courses)
        completed_count = CourseProgress.objects.filter(user=request.user, completed=True).count()
        open_tickets_count = Ticket.objects.filter(user=request.user, status='open').count()

    return render(request, 'student_dashboard.html', {
        'category_data': category_data,
        'notifications': notifications,
        'notification_count': notification_count,
        'slider_images': slider_images,
        'enrolled_courses': enrolled_courses[:4],
        'enrolled_count': enrolled_count,
        'completed_count': completed_count,
        'open_tickets_count': open_tickets_count,
    })



from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from .models import PaidCourse, CourseContent, CourseProgress


from django.shortcuts import get_object_or_404, redirect
from .models import CourseProgress, CourseContent

from django.urls import reverse
from django.shortcuts import get_object_or_404, redirect
from .models import PaidCourse, CourseContent

from django.shortcuts import get_object_or_404, redirect
from django.http import HttpResponse
from lmsapp.models import PaidCourse, CourseContent, CourseProgress  # Ensure models are imported

from django.shortcuts import get_object_or_404, redirect
from django.http import JsonResponse, HttpResponse
from .models import PaidCourse, CourseContent, CourseProgress

from django.shortcuts import get_object_or_404, redirect
from django.http import JsonResponse
from .models import PaidCourse, CourseContent, CourseProgress

from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse

 # Only if you can't use CSRF tokens in JS
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required
from .models import PaidCourse, CourseContent, CourseProgress
  # Required for AJAX POST requests without Django's default CSRF setup
@login_required
def mark_content_completed(request, course_id, content_id):
    if request.method == "POST":
        course = get_object_or_404(PaidCourse, id=course_id)
        content = get_object_or_404(CourseContent, id=content_id)

        progress, created = CourseProgress.objects.get_or_create(
            user=request.user,
            course=course,
            content=content
        )

        if not progress.completed:
            progress.completed = True
            progress.save()

        # Calculate updated progress percentage
        total_contents = course.contents.count()
        completed_contents = CourseProgress.objects.filter(user=request.user, course=course, completed=True).count()
        progress_percentage = (completed_contents / total_contents) * 100 if total_contents > 0 else 0

        return JsonResponse({
            "message": "Marked as completed",
            "completed": True,
            "progress_percentage": round(progress_percentage, 2),
            "course_id": course.id
        })

    return JsonResponse({"error": "Invalid request"}, status=400)


from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from .models import CourseProgress, PaidCourse

@login_required
def get_course_progress(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)
    progress = CourseProgress.objects.filter(user=request.user, course=course, completed=True).count()
    total_contents = course.contents.count()
    progress_percentage = (progress / total_contents) * 100 if total_contents > 0 else 0
    
    return JsonResponse({"percentage": round(progress_percentage, 2)})



from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from .models import Ticket
from .forms import TicketForm

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import HttpResponse
from .models import Ticket

# Check if the user is an admin or sub-admin
def is_admin(user):
    return user.is_subadmin or user.is_superuser

@login_required
def raise_ticket(request):
    """Allow students to raise a ticket without using Django forms."""
    if request.method == "POST":
        subject = request.POST.get("subject")
        description = request.POST.get("description")

        if subject and description:
            Ticket.objects.create(user=request.user, subject=subject, description=description)
            return redirect("ticket_list")
        else:
            return HttpResponse("All fields are required.", status=400)

    return render(request, "raise_ticket.html")



@login_required
def ticket_list(request):
    """Students see their tickets, Admins see all tickets."""
    if request.user.is_staff or request.user.is_superuser:
        tickets = Ticket.objects.all().order_by("-created_at")  # Admins/Sub-Admins see all
    else:
        tickets = Ticket.objects.filter(user=request.user).order_by("-created_at")  # Students see only their own
    notifications = Notification.objects.all().order_by('-created_at')     
    return render(request, "ticket_list.html", {"tickets": tickets,'notifications':notifications})

from django.shortcuts import render

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from .models import Ticket

@login_required
def ticket_to_admin(request):
    tickets = Ticket.objects.all().order_by("-created_at")
    open_ticket_count = Ticket.objects.filter(status='open').count()
    return render(request, "ticket_to_admin.html", {
        "tickets": tickets,
        "open_ticket_count": open_ticket_count
    })


from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.contrib.auth.decorators import login_required
from .models import Ticket
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt  # REMOVE this in production
from django.contrib.auth.decorators import login_required
from .models import Ticket


@login_required
def close_ticket(request, ticket_id):
    """ Close the ticket and update the database. """
    ticket = get_object_or_404(Ticket, id=ticket_id)
    
    if request.method == "POST":
        ticket.status = "closed"
        ticket.save()
        messages.success(request, "Ticket closed successfully.")
    
    return redirect("ticket_to_admin")  # Change to your actual view name

from django.contrib.auth import get_user_model

User = get_user_model()


from django.core.paginator import Paginator
from django.shortcuts import render
from .models import CustomUser

from django.core.paginator import Paginator
from django.db.models import Q
from .models import CustomUser


   




from datetime import datetime

@login_required
def user_list(request):
    query = request.GET.get('q', '')
    sort = request.GET.get('sort', '')
    status = request.GET.get('status', '')
    date_str = request.GET.get('created_at', '')

    user_list = CustomUser.objects.all()

    # 🔍 Query Filter
    if query:
        user_list = user_list.filter(
            Q(email__icontains=query) |
            Q(mobile__icontains=query)
        )

    # 📅 Date Filter
    if date_str:
        try:
            date_obj = datetime.strptime(date_str, '%Y-%m-%d').date()
            start_datetime = datetime.combine(date_obj, datetime.min.time())
            end_datetime = datetime.combine(date_obj, datetime.max.time())
            user_list = user_list.filter(created_at__range=(start_datetime, end_datetime))
        except ValueError:
            pass

    # ✅ Status Filter (Separate)
    if status == 'verified':
        user_list = user_list.filter(is_verified=True)
    elif status == 'not_verified':
        user_list = user_list.filter(is_verified=False)

    # ✅ Sort Logic (Separate)
    if sort == 'first_name_asc':
        user_list = user_list.order_by('first_name')
    elif sort == 'first_name_desc':
        user_list = user_list.order_by('-first_name')
    elif sort == 'last_name_asc':
        user_list = user_list.order_by('last_name')
    elif sort == 'last_name_desc':
        user_list = user_list.order_by('-last_name')
    elif sort == 'created_newest':
        user_list = user_list.order_by('-created_at')
    elif sort == 'created_oldest':
        user_list = user_list.order_by('created_at')
    else:
        user_list = user_list.order_by('-created_at')  # Default sort

    paginator = Paginator(user_list, 10)
    page_number = request.GET.get('page')
    users = paginator.get_page(page_number)

    return render(request, 'admin_user_list.html', {
        'users': users,
        'query': query,
        'sort': sort,
        'status': status,
    })





import openpyxl
from django.http import HttpResponse
from .models import NewPayment

def export_users_to_excel(request):
    # Get unique users who made a payment
    seen_emails = set()
    unique_payments = []

    all_payments = NewPayment.objects.select_related('user').all()

    for payment in all_payments:
        email = payment.user.email
        if email not in seen_emails:
            unique_payments.append(payment)
            seen_emails.add(email)

    # Create Excel workbook
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Paid Students"

    # Headers
    headers = ['Sr. No.', 'Email', 'First Name', 'Last Name', 'Mobile']
    ws.append(headers)

    # Data rows
    for index, payment in enumerate(unique_payments, start=1):
        user = payment.user
        ws.append([
            index,
            user.email,
            user.first_name or 'N/A',
            user.last_name or 'N/A',
            user.mobile or 'N/A',
        ])

    # Create HTTP response
    response = HttpResponse(
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )
    response['Content-Disposition'] = 'attachment; filename=paid_students.xlsx'
    wb.save(response)
    return response


# start

@login_required
def student_paid_courses(request):
    courses = PaidCourse.objects.all().order_by('-id')
    return render(request, 'student_paid_courses.html', {'courses': courses})





from collections import defaultdict
from django.shortcuts import render, get_object_or_404
from .models import PaidCourse






from .models import UserCourseAccess  # Add this import


from django.db.models import Q
from collections import defaultdict
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render
from .models import PaidCourse, NewPayment, UserCourseAccess, CourseContent, CourseProgress

# @login_required
# def display_paid_content(request, course_id):
#     course = get_object_or_404(PaidCourse, id=course_id)
#     payment = NewPayment.objects.filter(user=request.user, course=course, status="success").first()
#     manual_access = UserCourseAccess.objects.filter(user=request.user, course=course).exists()
    
#     contents = course.contents.all()
#     grouped_contents = defaultdict(list)
#     for content in contents:
#         grouped_contents[content.title].append(content)

#     has_access = bool(payment) or manual_access

#     # ✅ Fetch from DB, not recalculate
#     progress = CourseProgress.objects.filter(user=request.user, course=course).first()
#     progress_percentage = progress.progress_percentage if progress else 0

#     return render(request, 'display_paid_content.html', {
#         'course': course,
#         'grouped_contents': dict(grouped_contents),
#         'has_access': has_access,
#         'progress_percentage': progress_percentage
#     })



from django.shortcuts import render, redirect, get_object_or_404
from collections import defaultdict
from .models import PaidCourse, CourseReview, NewPayment, UserCourseAccess, CourseProgress
from django.contrib.auth.decorators import login_required
from django.db.models import Avg

from django.contrib.auth.models import AnonymousUser

def display_paid_content(request, course_id):
    from collections import defaultdict
    from .models import PaidCourse, CourseReview, NewPayment, UserCourseAccess, CourseProgress, CourseContent, CompletedContent
    from django.db.models import Avg
    from django.shortcuts import render, get_object_or_404, redirect

    course = get_object_or_404(PaidCourse, id=course_id)
    contents = course.contents.all().order_by('order', 'id')
    grouped_contents = defaultdict(list)
    for content in contents:
        grouped_contents[content.title].append(content)

    is_logged_in = request.user.is_authenticated
    has_access = False
    progress_percentage = 0
    completed_ids = []
    cart = request.session.get('cart', [])
    in_cart = course.id in cart
    category = course.category
    


    if is_logged_in:
        # Check if user has access
        has_access = (
            # NewPayment.objects.filter(user=request.user, course=course, status="success").exists() or
            # UserCourseAccess.objects.filter(user=request.user, course=course).exists()
            UserCourseAccess.objects.filter(user=request.user, course=course).exists()
        )

        # Progress
        progress = CourseProgress.objects.filter(user=request.user, course=course).first()
        if progress:
            progress_percentage = progress.progress_percentage

        # Completed content
        completed_ids = CompletedContent.objects.filter(user=request.user, course=course).values_list('content_id', flat=True)

        # Handle POST review actions
        if request.method == "POST":
            if "submit_review" in request.POST:
                review_text = request.POST.get("review", "").strip()
                rating = int(request.POST.get("rating", 0))
                if 1 <= rating <= 5 and review_text:
                    CourseReview.objects.create(
                        course=course,
                        user=request.user,
                        review=review_text,
                        rating=rating
                    )
                return redirect('display_paid_content', course_id=course.id)

            elif "update_review" in request.POST:
                review_id = request.POST.get("review_id")
                review_obj = get_object_or_404(CourseReview, id=review_id, user=request.user)
                review_text = request.POST.get("review", "").strip()
                rating = int(request.POST.get("rating", 0))
                if 1 <= rating <= 5 and review_text:
                    review_obj.review = review_text
                    review_obj.rating = rating
                    review_obj.save()
                return redirect('display_paid_content', course_id=course.id)

            elif "delete_review" in request.POST:
                review_id = request.POST.get("review_id")
                CourseReview.objects.filter(id=review_id, user=request.user).delete()
                return redirect('display_paid_content', course_id=course.id)

    reviews = CourseReview.objects.filter(course=course).order_by('-created_at')
    title_count = CourseContent.objects.filter(course=course).values('title').distinct().count()
    average_rating = CourseReview.objects.filter(course=course).aggregate(avg_rating=Avg('rating'))['avg_rating'] or 0

    return render(request, 'display_paid_content.html', {
        'course': course,
        'grouped_contents': dict(grouped_contents),
        'has_access': has_access,
        'progress_percentage': progress_percentage,
        'reviews': reviews,
        'title_count': title_count,
        'average_rating': round(average_rating, 1),
        'completed_ids': list(completed_ids),
        'is_logged_in': is_logged_in,
        'in_cart': in_cart,  
        "category": category 
    })




# payment


    
    
# go
 

import hashlib, random, string
from django.conf import settings
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.views.decorators.csrf import csrf_exempt
from .models import PaidCourse, NewPayment
from collections import defaultdict

def generate_txnid():
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=12))




# @login_required
# def initiate_payment(request, course_id):
#     course = get_object_or_404(PaidCourse, id=course_id)
#     user = request.user

#     txnid = generate_txnid()
#     amount = str(course.course_price)
#     productinfo = course.course_title
#     firstname = user.first_name or user.username
#     email = user.email
#     # phone = "9999999999"
#     # keep above phone field in comment if you are working on live and for local keep below commented
#     phone = user.mobile  # Or from user profile

#     key = settings.EASEBUZZ_MERCHANT_KEY
#     salt = settings.EASEBUZZ_SALT

#     hash_string = f"{key}|{txnid}|{amount}|{productinfo}|{firstname}|{email}|||||||||||{salt}"
#     hashh = hashlib.sha512(hash_string.encode('utf-8')).hexdigest().lower()


#     # payment = NewPayment.objects.create(
#     #     user=user,
#     #     course=course,
#     #     amount=amount,
#     #     txnid=txnid,
#     #     status="initiated"
#     # )

#     context = {
#         "payment_url": "https://testpay.easebuzz.in/pay/secure" if settings.EASEBUZZ_USE_SANDBOX else "https://pay.easebuzz.in/pay/secure",
#         "MERCHANT_KEY": key,
#         "txnid": txnid,
#         "amount": amount,
#         "productinfo": productinfo,
#         "firstname": firstname,
#         "email": email,
#         "phone": phone,
#         # "surl": request.build_absolute_uri('/payment/success/'),
#         # "furl": request.build_absolute_uri('/payment/failure/'),
#         # this below should be in comment if you want to make payment on local
#         "surl": "https://profitmaxacademy.in/payment/success/",
#         "furl": "https://profitmaxacademy.in/payment/failure/",

#         "hashh": hashh
#     }
#     return render(request, "initiate_payment.html", context)

# @login_required
# def initiate_payment(request, course_id=None):
#     user = request.user

#     # If coming from cart page
#     if request.method == "POST" and request.POST.get("total_amount"):
#         course_ids = request.POST.getlist("course_ids")
#         total_amount = request.POST.get("total_amount")
#         # For now just pick first course for product info
#         course = PaidCourse.objects.filter(id=course_ids[0]).first()
#         amount = str(total_amount)
#     else:
#         # Old single-course buy now
#         course = get_object_or_404(PaidCourse, id=course_id)
#         amount = str(course.course_price)

#     txnid = generate_txnid()
#     productinfo = course.course_title if course else "Multiple Courses"
#     firstname = user.first_name or user.username
#     email = user.email


#     phone = "9999999999"
#     # keep above phone field in comment if you are working on live and for local keep below commented
#     # phone = user.mobile

#     key = settings.EASEBUZZ_MERCHANT_KEY
#     salt = settings.EASEBUZZ_SALT

#     hash_string = f"{key}|{txnid}|{amount}|{productinfo}|{firstname}|{email}|||||||||||{salt}"
#     hashh = hashlib.sha512(hash_string.encode('utf-8')).hexdigest().lower()

#     # Save initiated payment with total
#     # NewPayment.objects.create(
#     #     user=user,
#     #     course=course,
#     #     amount=amount,
#     #     txnid=txnid,
#     #     status="initiated"
#     # )

#     context = {
#         "payment_url": "https://testpay.easebuzz.in/pay/secure" if settings.EASEBUZZ_USE_SANDBOX else "https://pay.easebuzz.in/pay/secure",
#         "MERCHANT_KEY": key,
#         "txnid": txnid,
#         "amount": amount,
#         "productinfo": productinfo,
#         "firstname": firstname,
#         "email": email,
#         "phone": phone,

#         "surl": request.build_absolute_uri('/payment/success/'),
#         "furl": request.build_absolute_uri('/payment/failure/'),
#         # this below should be in comment if you want to make payment on local
#         # "surl": "https://profitmaxacademy.in/payment/success/",
#         # "furl": "https://profitmaxacademy.in/payment/failure/",
        
#         "hashh": hashh
#     }
#     return render(request, "initiate_payment.html", context)

#o

# @login_required
# def initiate_payment(request, course_id=None):
#     user = request.user

#     coupon_code = request.POST.get("coupon_code")
#     discount_percent = request.POST.get("discount_percent") or 0
#     discount_amount = request.POST.get("discount_amount") or 0

#     if request.method == "POST" and request.POST.get("total_amount"):
#         course_ids = request.POST.getlist("course_ids")
#         total_amount = request.POST.get("total_amount")
#         course = PaidCourse.objects.filter(id=course_ids[0]).first()
#         amount = str(total_amount)
#     else:
#         course = get_object_or_404(PaidCourse, id=course_id)
#         amount = str(course.course_price)

#     txnid = generate_txnid()
#     productinfo = course.course_title if course else "Multiple Courses"
#     firstname = user.first_name or user.username
#     email = user.email
    
#     # phone = "9999999999"
#     # keep above phone field in comment if you are working on live and for local keep below commented
#     phone = user.mobile

#     key = settings.EASEBUZZ_MERCHANT_KEY
#     salt = settings.EASEBUZZ_SALT

#     hash_string = f"{key}|{txnid}|{amount}|{productinfo}|{firstname}|{email}|||||||||||{salt}"
#     hashh = hashlib.sha512(hash_string.encode('utf-8')).hexdigest().lower()

#     context = {
#         "payment_url": "https://testpay.easebuzz.in/pay/secure" if settings.EASEBUZZ_USE_SANDBOX else "https://pay.easebuzz.in/pay/secure",
#         "MERCHANT_KEY": key,
#         "txnid": txnid,
#         "amount": amount,
#         "productinfo": productinfo,
#         "firstname": firstname,
#         "email": email,
#         "phone": phone,

#         # "surl": request.build_absolute_uri(
#         #     f'/payment/success/?coupon_code={coupon_code}&discount_percent={discount_percent}&discount_amount={discount_amount}&original_amount={course.course_price if course else amount}'
#         # ),
#         # "furl": request.build_absolute_uri('/payment/failure/'),

#         # this below should be in comment if you want to make payment on local

#         'surl' :(
#         f"https://profitmaxacademy.in/payment/success/"
#         f"?coupon_code={coupon_code}&discount_percent={discount_percent}"
#         f"&discount_amount={discount_amount}&original_amount={course.course_price if course else amount}"
#     ),
#         "furl": "https://profitmaxacademy.in/payment/failure/",
        


#         "hashh": hashh
#     }
#     return render(request, "initiate_payment.html", context)

# new

from urllib.parse import urlencode   # <-- add this
import hashlib
@login_required
def initiate_payment(request, course_id=None):
    user = request.user

    coupon_code = request.POST.get("coupon_code")
    discount_percent = request.POST.get("discount_percent") or 0
    discount_amount = request.POST.get("discount_amount") or 0

    if request.method == "POST" and request.POST.get("total_amount"):
        course_ids = request.POST.getlist("course_ids")
        total_amount = request.POST.get("total_amount")
        course = PaidCourse.objects.filter(id=course_ids[0]).first()
        amount = "{:.2f}".format(float(total_amount))
    else:
        course = get_object_or_404(PaidCourse, id=course_id)
        amount = "{:.2f}".format(float(course.course_price))

    txnid = generate_txnid()
    productinfo = course.course_title if course else "Multiple Courses"   # ✅ FIXED
    firstname = user.first_name or user.username
    email = user.email
    phone = user.mobile or "9999999999"   # ✅ fallback for sandbox

    key = settings.EASEBUZZ_MERCHANT_KEY
    salt = settings.EASEBUZZ_SALT

    # ✅ Ensure hash string matches exactly what’s sent
    hash_string = f"{key}|{txnid}|{amount}|{productinfo}|{firstname}|{email}|||||||||||{salt}"
    hashh = hashlib.sha512(hash_string.encode("utf-8")).hexdigest().lower()

    query_params = urlencode({
        "coupon_code": coupon_code,
        "discount_percent": discount_percent,
        "discount_amount": discount_amount,
        "original_amount": course.course_price if course else amount,
        })

    # ✅ success/failure URL handling
    if settings.EASEBUZZ_USE_SANDBOX:
       
        surl = request.build_absolute_uri(f'/payment/success/?{query_params}')
        furl = request.build_absolute_uri('/payment/failure/')
        payment_url = "https://testpay.easebuzz.in/pay/secure"
    else:
        
        surl = f"https://profitmaxacademy.in/payment/success/?{query_params}"
        furl = "https://profitmaxacademy.in/payment/failure/"
        payment_url = "https://pay.easebuzz.in/pay/secure"

    context = {
        "payment_url":  payment_url,
        "MERCHANT_KEY": key,
        "txnid": txnid,
        "amount": amount,
        "productinfo": productinfo,
        "firstname": firstname,
        "email": email,
        "phone": phone,
        "surl": surl,
        "furl": furl,
        "hashh": hashh,
    }
    return render(request, "initiate_payment.html", context)




# @csrf_exempt
# def payment_success(request):
#     txnid = request.POST.get("txnid")
#     status = request.POST.get("status")
#     amount = request.POST.get("amount")
#     email = request.POST.get("email")
#     productinfo = request.POST.get("productinfo")

#     user = CustomUser.objects.filter(email=email).first()
#     course = PaidCourse.objects.filter(course_title=productinfo).first()

#     if status == "success" and user and course:
#         # Only save successful payment
#         NewPayment.objects.create(
#             user=user,
#             course=course,
#             amount=amount,
#             txnid=txnid,
#             status=status,
#             invoice_created=True,  # Always True for online
#             created_at=timezone.now()
#         )

#         UserCourseAccess.objects.get_or_create(user=user, course=course)



#         return redirect('display_paid_content', course_id=course.id)
#     else:
#         return render(request, 'payment_failed.html')

@csrf_exempt
def payment_success(request):
    txnid = request.POST.get("txnid")
    status = request.POST.get("status")
    amount = request.POST.get("amount")
    email = request.POST.get("email")
    productinfo = request.POST.get("productinfo")

    # Get coupon details from URL params
    coupon_code = request.GET.get("coupon_code")
    discount_percent = request.GET.get("discount_percent") or 0
    discount_amount = request.GET.get("discount_amount") or 0
    original_amount = request.GET.get("original_amount") or amount

    user = CustomUser.objects.filter(email=email).first()
    course = PaidCourse.objects.filter(course_title=productinfo).first()

    if status == "success" and user and course:
        NewPayment.objects.create(
            user=user,
            course=course,
            original_amount=original_amount,
            amount=amount,
            discount_amount=discount_amount,
            coupon_code=coupon_code,
            discount_percent=discount_percent,
            txnid=txnid,
            status=status,
            invoice_created=True
        )

        UserCourseAccess.objects.get_or_create(user=user, course=course)
        return redirect('display_paid_content', course_id=course.id)
    else:
        return render(request, 'payment_failed.html')


@csrf_exempt
def payment_failure(request):
    txnid = request.POST.get("txnid")
    try:
        payment = NewPayment.objects.get(txnid=txnid)
        payment.status = "failed"
        payment.save()
    except NewPayment.DoesNotExist:
        pass
    return render(request, 'payment_failed.html')








# use user pass test to know weather the login is of admin or user
import uuid  # Add this at the top
from django.utils import timezone
from django.shortcuts import get_object_or_404

from django.utils import timezone
import uuid

import uuid
from django.utils import timezone
from django.shortcuts import get_object_or_404, redirect, render
from django.contrib.auth.decorators import login_required, user_passes_test
from django.core.mail import send_mail
from django.conf import settings
from .models import CustomUser, PaidCourse, NewPayment, Invoice, UserCourseAccess

@login_required
@user_passes_test(lambda u: u.is_superuser)
def grant_course_access(request):
    user_query = request.GET.get('user_search', '').strip()
    course_query = request.GET.get('course_search', '').strip()

    # Filter users (excluding staff/superuser)
    users = CustomUser.objects.filter(is_staff=False, is_superuser=False)
    if user_query:
        users = users.filter(
            Q(mobile__icontains=user_query) | Q(email__icontains=user_query))

    # Filter courses
    courses = PaidCourse.objects.all()
    if course_query:
        courses = courses.filter(course_code__icontains=course_query)

    if request.method == "POST":
        user_id = request.POST.get("user_id")
        course_id = request.POST.get("course_id")
        create_invoice = request.POST.get("create_invoice") == "on"
        amount_paid = request.POST.get("amount_paid")

        user = get_object_or_404(CustomUser, id=user_id)
        course = get_object_or_404(PaidCourse, id=course_id)

        final_amount = float(amount_paid) if amount_paid else course.course_price

        # Create payment record
        txn_id = f"MANUAL-{uuid.uuid4().hex[:8]}"
        payment = NewPayment.objects.create(
            user=user,
            course=course,
            amount=final_amount,

            txnid=txn_id,
            status="manual",
            invoice_created=create_invoice
        )

        # Create invoice if requested
        if create_invoice:
            invoice = Invoice.objects.create(
                user=user,
                course=course,
                course_title=course.course_title,
                course_fee=course.original_price,
                discount=course.discount_amount,
                paid_amount=final_amount,
                first_name=user.first_name,
                last_name=user.last_name,
                mobile=user.mobile,
                email=user.email,
            )
            # Optional link to payment if model supports it
            if hasattr(Invoice, 'payment'):
                invoice.payment = payment
                invoice.save()

        # Grant access
        UserCourseAccess.objects.get_or_create(user=user, course=course)

        # Send email to admin & user using dynamic SMTP config
        from .email_utils import get_active_email_config, send_configured_email
        sender_email = get_active_email_config()['from_email'] or settings.DEFAULT_FROM_EMAIL

        full_name = f"{user.first_name} {user.last_name}".strip() or user.username
        subject_admin = f"Course Access Granted to {full_name}"
        message_admin = (
            f"Hello Admin,\n\n"
            f"The following user has been granted course access manually:\n\n"
            f"Name: {full_name}\n"
            f"Email: {user.email}\n"
            f"Mobile: {user.mobile}\n"
            f"Course: {course.course_title}\n\n"
            f"This was done through the admin grant access panel.\n\n"
            f"Regards,\n"
            f"ProfitMax Academy System"
        )
        send_configured_email(subject_admin, message_admin, ['lmstechmax@gmail.com'])

        # Send email to user
        subject_user = f"Course Access Granted: {course.course_title}"
        message_user = (
            f"Hello {full_name},\n\n"
            f"You have been granted access to the course: {course.course_title}.\n\n"
            f"You can now log in to your dashboard and start learning.\n\n"
            f"Regards,\n"
            f"ProfitMax Academy Team"
        )
        send_configured_email(subject_user, message_user, [user.email])

        return redirect('grant_course_access')

    # GET request — return filtered users & courses
    return render(request, "grant_course_access.html", {
        "users": users,
        "courses": courses,
        "user_query": user_query,
        "course_query": course_query,
    })


# from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from .models import CourseProgress, PaidCourse, CourseContent,CompletedContent

@login_required
def mark_content_complete(request):
    if request.method == "POST":
        user = request.user
        course_id = request.POST.get("course_id")
        content_id = request.POST.get("content_id")

        course = get_object_or_404(PaidCourse, id=course_id)
        content = get_object_or_404(CourseContent, id=content_id)

        # ✅ Store completed content in the database
        CompletedContent.objects.get_or_create(user=user, course=course, content=content)

        # ✅ Calculate progress
        total_content = CourseContent.objects.filter(course=course).count()
        completed_count = CompletedContent.objects.filter(user=user, course=course).count()
        percentage = int((completed_count / total_content) * 100) if total_content > 0 else 0

        # ✅ Update progress
        progress, created = CourseProgress.objects.get_or_create(user=user, course=course)
        progress.progress_percentage = percentage
        progress.completed = (percentage == 100)
        progress.save()

        return redirect('display_paid_content', course_id=course.id)




# views.py
from django.shortcuts import render, get_object_or_404
from .models import PaidCourse, CourseProgress, NewPayment, UserCourseAccess
from django.contrib.auth.decorators import login_required, user_passes_test
from .models import CustomUser  # Make sure this is correctly imported

@login_required
# @user_passes_test(lambda u: u.is_superuser)
@user_passes_test(is_admin_or_subadmin)
def enrollment_tracking(request):
    courses = PaidCourse.objects.all()
    selected_course = None
    completed_students = []
    ongoing_students = []
    total_students = 0
    search_code = ""

    if request.method == "POST":
        action = request.POST.get("action")  # "search" or "view"
        search_code = request.POST.get("search_code", "").strip()
        course_id = request.POST.get("course_id")

        # 🔍 Search Action
        if action == "search" and search_code:
            matched_courses = PaidCourse.objects.filter(course_code__icontains=search_code)
            courses = matched_courses  # Filtered list in dropdown
            if matched_courses.count() == 1:
                selected_course = matched_courses.first()
                course_id = selected_course.id  # Prepare for progress fetch

        # 📊 View Progress Action (also triggered after successful search)
        if (action == "view" and course_id) or (action == "search" and selected_course):
            if not selected_course:
                selected_course = get_object_or_404(PaidCourse, id=course_id)

            paid_users = NewPayment.objects.filter(course=selected_course, status="success").values_list('user', flat=True)
            manual_users = UserCourseAccess.objects.filter(course=selected_course).values_list('user', flat=True)
            all_user_ids = set(list(paid_users) + list(manual_users))
            users = CustomUser.objects.filter(id__in=all_user_ids)

            for user in users:
                progress = CourseProgress.objects.filter(user=user, course=selected_course).first()
                if progress and progress.progress_percentage == 100:
                    completed_students.append(user)
                else:
                    ongoing_students.append(user)

            total_students = len(users)

    return render(request, "enrollment_tracking.html", {
        "courses": courses,
        "selected_course": selected_course,
        "completed_students": completed_students,
        "ongoing_students": ongoing_students,
        "total_students": total_students,
        "search_code": search_code,
    })


from django.shortcuts import render, get_object_or_404
from .models import PaidCourse, CourseContent
from django.urls import reverse

from collections import defaultdict

from django.shortcuts import render, get_object_or_404


# paid course view for admin



from django.shortcuts import render, get_object_or_404, redirect
from .models import PaidCourse, CourseContent, CourseReview
from django.contrib.admin.views.decorators import staff_member_required

# def view_content(request, course_id):
#     course = get_object_or_404(PaidCourse, id=course_id)

#     # Optional: Delete review if GET param is passed
#     if 'delete_review' in request.GET:
#         review_id = request.GET.get('delete_review')
#         CourseReview.objects.filter(id=review_id).delete()
#         return redirect('view_content', course_id=course.id)

#     contents = CourseContent.objects.filter(course=course).order_by('title')
#     grouped_contents = {}
#     for content in contents:
#         grouped_contents.setdefault(content.title, []).append(content)

#     reviews = CourseReview.objects.filter(course=course).order_by('-created_at')

#     context = {
#         'course': course,
#         'grouped_contents': grouped_contents,
#         'reviews': reviews,
#         'is_admin_view': True,
#     }
#     return render(request, 'view_content.html', context)


from django.contrib.auth.decorators import login_required
from .models import PaidCourse, CourseContent, CourseReview, CustomUser

@user_passes_test(is_admin_or_subadmin)
def view_content(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)
    title_count = CourseContent.objects.filter(course=course).values('title').distinct().count()
    average_rating = CourseReview.objects.filter(course=course).aggregate(avg_rating=Avg('rating'))['avg_rating'] or 0

    # ✅ Handle deletion
    if 'delete_review' in request.GET:
        review_id = request.GET.get('delete_review')
        CourseReview.objects.filter(id=review_id).delete()
        return redirect('view_content', course_id=course.id)

    # ✅ Handle Fake Review Form
    if request.method == "POST" and "submit_fake_review" in request.POST:
        display_name = request.POST.get("display_name")
        rating = int(request.POST.get("rating"))
        review_text = request.POST.get("review")
       

        CourseReview.objects.create(
            course=course,
            user=request.user,  # required field, but won't be shown
            review=review_text,
            rating=rating,
            display_name=display_name,
            is_admin_generated=True,
        )
        return redirect('view_content', course_id=course.id)

    contents = CourseContent.objects.filter(course=course).order_by('order', 'id')
    grouped_contents = {}
    for content in contents:
        grouped_contents.setdefault(content.title, []).append(content)

    reviews = CourseReview.objects.filter(course=course).order_by('-created_at')

    context = {
        'course': course,
        'grouped_contents': grouped_contents,
        'reviews': reviews,
        'is_admin_view': True,
        'title_count': title_count,
        'average_rating': round(average_rating, 1),
    }
    return render(request, 'view_content.html', context)



from django.shortcuts import render
from .models import PaidCourse

@login_required
def paid_course_list(request):
    courses = PaidCourse.objects.all()
    return render(request, 'course_list.html', {'courses': courses})


from django.shortcuts import render
from .models import NewPayment

@login_required
def paid_students_list(request):
    seen_emails = set()
    unique_payments = []

    all_payments = NewPayment.objects.select_related('user').all()

    for payment in all_payments:
        email = payment.user.email
        if email not in seen_emails:
            unique_payments.append(payment)
            seen_emails.add(email)

    return render(request, 'paid_students_list.html', {'payments': unique_payments})



from django.shortcuts import get_object_or_404, redirect
from django.contrib import messages
from .models import UserCourseAccess, CustomUser, PaidCourse, RevokedAccess, NewPayment

# @require_POST
def revoke_course_access(request, payment_id):
    payment = get_object_or_404(NewPayment, id=payment_id)
    
    if not payment.is_revoked:
        payment.is_revoked = True
        payment.save()
        
        # Create revocation record
        RevokedAccess.objects.create(
            user=payment.user,
            course=payment.course,
            payment=payment
        )
        
        # Remove access if using UserCourseAccess
        UserCourseAccess.objects.filter(user=payment.user, course=payment.course).delete()
        
        messages.success(request, "Course access revoked successfully")
    else:
        messages.warning(request, "Access was already revoked")
    
    return redirect('user_detail', user_id=payment.user.id)




# @require_POST
def restore_course_access_view(request, payment_id):
    payment = get_object_or_404(NewPayment, id=payment_id)
    
    if payment.is_revoked:
        payment.is_revoked = False
        payment.save()
        
        # Restore access
        UserCourseAccess.objects.get_or_create(
            user=payment.user,
            course=payment.course
        )
        
        # Remove revocation record
        RevokedAccess.objects.filter(payment=payment).delete()
        
        messages.success(request, "Course access restored successfully")
    else:
        messages.warning(request, "Access was not revoked")
    
    return redirect('user_detail', user_id=payment.user.id)



from .models import CustomUser, NewPayment, Invoice, UserCourseAccess

from .models import CustomUser, NewPayment, Invoice, UserCourseAccess, RevokedAccess
@login_required
def user_detail_view(request, user_id):
    user = get_object_or_404(CustomUser, id=user_id)
    payments = NewPayment.objects.filter(user=user).select_related('course').order_by('-created_at')
    
    # Get all invoices for this user
    invoices = Invoice.objects.filter(user=user)
    
    # Create mapping of payment IDs to invoices
    invoice_map = {}
    for invoice in invoices:
        # For online payments, match by course and amount
        if invoice.payment:
            invoice_map[invoice.payment_id] = invoice
        else:
            # For manual payments without direct payment reference
            key = (invoice.course_id, float(invoice.paid_amount))
            invoice_map[key] = invoice
    
    for payment in payments:
        # Find invoice - check direct payment reference first
        payment.invoice = None
        
        # Check for direct payment reference in invoice
        if hasattr(Invoice, 'payment'):
            payment.invoice = Invoice.objects.filter(payment=payment).first()
        
        # If not found, try matching by course and amount
        if not payment.invoice:
            payment.invoice = invoice_map.get((payment.course_id, float(payment.amount)))
        
        # Set flags for template
        payment.invoice_exists = bool(payment.invoice)
        payment.access_revoked = payment.is_revoked
    
    return render(request, 'user_detail.html', {
        'user': user,
        'payments': payments,
    })

from .models import Invoice, PaidCourse, CustomUser, NewPayment

def generate_invoice_view(request, payment_id):
    payment = get_object_or_404(NewPayment, id=payment_id)
    
    # Check for existing invoice for THIS payment
    invoice = Invoice.objects.filter(payment=payment).first()
    
    if invoice:
        return render(request, 'invoice_detail.html', {'invoice': invoice,'payment': payment})
    
    try:
        invoice = Invoice.objects.create(
            payment=payment,  # Critical link
            user=payment.user,
            course=payment.course,

            # Course snapshot
            course_title=payment.course.course_title,
            course_fee=payment.course.original_price,
            discount=payment.course.discount_amount,

            # Payment snapshot
            paid_amount=payment.amount,
            coupon_code=payment.coupon_code,
            discount_percent=payment.discount_percent,
            discount_amount=payment.discount_amount,

            # User details
            first_name=payment.user.first_name,
            last_name=payment.user.last_name,
            mobile=payment.user.mobile,
            email=payment.user.email,
        )
        
        payment.invoice_created = True
        payment.save()
        
        return render(request, 'invoice_detail.html', {'invoice': invoice,'payment': payment})
    
    except Exception as e:
        messages.error(request, f"Error generating invoice: {str(e)}")
        return redirect('user_detail', user_id=payment.user.id)



# single device login
from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver
from django.contrib.sessions.models import Session
from lmsapp.models import UserSession  # adjust as needed

@receiver(user_logged_in)
def enforce_single_session(sender, request, user, **kwargs):
    if request.session.session_key is None:
        request.session.save()

    session_key = request.session.session_key

    try:
        existing_session = UserSession.objects.get(user=user)
        if existing_session.session_key != session_key:
            # Delete the old session
            Session.objects.filter(session_key=existing_session.session_key).delete()
    except UserSession.DoesNotExist:
        existing_session = UserSession(user=user)

    # Save the new session key
    existing_session.session_key = session_key
    existing_session.save()



from django.views.decorators.http import require_POST
from django.shortcuts import get_object_or_404, redirect
from .models import Invoice

@require_POST
def cancel_invoice_view(request, invoice_id):
    invoice = get_object_or_404(Invoice, id=invoice_id)
    if not invoice.is_canceled:
        invoice.is_canceled = True
        invoice.save()
    return redirect('user_detail', user_id=invoice.user.id)


@require_POST
def toggle_invoice_status_view(request, invoice_id):
    invoice = get_object_or_404(Invoice, id=invoice_id)
    invoice.is_canceled = not invoice.is_canceled
    invoice.save()

    # Sync with NewPayment model
    payment = NewPayment.objects.filter(user=invoice.user, course=invoice.course, amount=invoice.paid_amount).first()
    if payment:
        payment.canceled_invoice = invoice.is_canceled
        payment.save()

    return redirect('user_detail', user_id=invoice.user.id)


from django.db.models import Sum
from .models import Invoice

# this is invoice calculation page which is not shifted to admin_dashboard page
def invoice_dashboard_view(request):
    active_total = Invoice.objects.filter(is_canceled=False).aggregate(Sum('paid_amount'))['paid_amount__sum'] or 0
    canceled_total = Invoice.objects.filter(is_canceled=True).aggregate(Sum('paid_amount'))['paid_amount__sum'] or 0
    total_amount = active_total + canceled_total

    return render(request, 'dashboard.html', {
        'active_total': active_total,
        'canceled_total': canceled_total,
        'total_amount': total_amount
    })



from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render
from .models import CourseContent  # adjust if your model name differs

from django.shortcuts import render

from django.shortcuts import render, get_object_or_404
from .models import CourseContent

def view_file(request, content_id):
    content = get_object_or_404(CourseContent, id=content_id)
    file_url = request.build_absolute_uri(content.resource_file.url)

    return render(request, "view_file.html", {
        "content": content,
        "user": request.user,
        "absolute_url": file_url,
    })




from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from .models import NewPayment

@login_required
def your_course(request):
    # Fetch only successful or manual payments
    purchased_payments = NewPayment.objects.filter(
        user=request.user,
        status__in=["success", "manual"]
    ).select_related('course')  # To avoid extra queries

    # Get unique courses by using a dictionary to eliminate duplicates
    unique_courses = {}
    for payment in purchased_payments:
        if payment.course.id not in unique_courses:
            unique_courses[payment.course.id] = payment.course

    # Convert dictionary values to list
    purchased_courses = list(unique_courses.values())
    notifications = Notification.objects.all().order_by('-created_at')

    return render(request, 'your_course.html', {'courses': purchased_courses,'notifications': notifications})



# views.py
import json
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from lmsapp.models import NewPayment, UserCourseAccess  # adjust as needed

@csrf_exempt
@require_POST
def easebuzz_webhook(request):
    try:
        data = json.loads(request.body)

        # Example data structure
        txn_status = data.get("status")
        txn_id = data.get("txnid")
        user_email = data.get("buyer_email")
        product_id = data.get("productinfo")  # or your custom field

        # Handle transaction success
        if txn_status == "success":
            # Update your models
            payment = NewPayment.objects.filter(transaction_id=txn_id).first()
            if payment:
                payment.status = "Success"
                payment.save()

                # Give course access (optional)
                UserCourseAccess.objects.get_or_create(
                    user=payment.user,
                    course=payment.course
                )

        elif txn_status == "failure":
            # Update status if needed
            payment = NewPayment.objects.filter(transaction_id=txn_id).first()
            if payment:
                payment.status = "Failed"
                payment.save()

        return HttpResponse("Webhook received", status=200)

    except Exception as e:
        print("Webhook Error:", e)
        return HttpResponse("Error", status=400)



from django.shortcuts import render
from .models import Invoice
@login_required
def canceled_invoice_view(request):
    # Get filter parameters
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')
    
    canceled_invoices = Invoice.objects.filter(is_canceled=True)
    
    # Apply date filters
    if specific_date:
        canceled_invoices = canceled_invoices.filter(date_created__date=specific_date)
    else:
        if date_from:
            canceled_invoices = canceled_invoices.filter(date_created__gte=date_from)
        if date_to:
            canceled_invoices = canceled_invoices.filter(date_created__lte=date_to)
    
    # Apply course filter
    if course_id:
        canceled_invoices = canceled_invoices.filter(course_id=course_id)
    
    canceled_invoices = canceled_invoices.select_related('course', 'user').order_by('-date_created')
    
    return render(request, 'canceled_invoice.html', {
        'canceled_invoices': canceled_invoices,
        'filter_params': request.GET,
    })



# views.py
from django.shortcuts import get_object_or_404, redirect
from django.contrib import messages
from .models import UserCourseAccess, CustomUser, PaidCourse, RevokedAccess  # include RevokedAccess

# def revoke_course_access(request, user_id, course_id):
#     if not request.user.is_superuser:
#         messages.error(request, "Permission denied.")
#         return redirect('admin_dashboard')

#     access = get_object_or_404(UserCourseAccess, user_id=user_id, course_id=course_id)
#     access.delete()

#     # Optionally log this revocation
#     RevokedAccess.objects.create(user_id=user_id, course_id=course_id)

#     messages.success(request, "Access to the course has been revoked.")
#     return redirect('user_detail', user_id=user_id)

@login_required
def manual_access_report(request):
    # Get filter parameters
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')
    
    manual_payments = NewPayment.objects.filter(status='manual')
    
    # Apply date filters
    if specific_date:
        manual_payments = manual_payments.filter(created_at__date=specific_date)
    else:
        if date_from:
            manual_payments = manual_payments.filter(created_at__gte=date_from)
        if date_to:
            manual_payments = manual_payments.filter(created_at__lte=date_to)
    
    # Apply course filter
    if course_id:
        manual_payments = manual_payments.filter(course_id=course_id)
    
    manual_payments = manual_payments.select_related('user', 'course')
    
    # Get all courses for filter display (if needed in template)
    all_courses = PaidCourse.objects.all()
    
    return render(request, 'manual_access_report.html', {
        'manual_payments': manual_payments,
        'all_courses': all_courses,
        'filter_params': request.GET,
    })
    

@login_required
def course_report(request):
    # Get filter parameters
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')
    
    courses = PaidCourse.objects.filter(newpayment__status__in=['manual', 'success'])
    
    # Apply date filters
    if specific_date:
        courses = courses.filter(newpayment__created_at__date=specific_date)
    else:
        if date_from:
            courses = courses.filter(newpayment__created_at__gte=date_from)
        if date_to:
            courses = courses.filter(newpayment__created_at__lte=date_to)
    
    # Apply course filter if selected
    if course_id:
        courses = courses.filter(id=course_id)
    
    courses = courses.annotate(total_enrollments=Count('newpayment')).distinct()
    
    return render(request, 'course_report.html', {
        'courses': courses,
        'all_courses': PaidCourse.objects.all(),  # For filter display
        'filter_params': request.GET,
    })

@login_required
def course_enrollment_detail(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)
    enrollments = NewPayment.objects.filter(course=course, status__in=['manual', 'success']).select_related('user')
    return render(request, 'course_enrollment_detail.html', {
        'course': course,
        'enrollments': enrollments
    })

    
@login_required    
def revoked_access_list_view(request):
    if not request.user.is_superuser:
        return redirect('admin_dashboard')
    
    # Get filter parameters
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')
    
    revoked_entries = RevokedAccess.objects.all()
    
    # Apply date filters
    if specific_date:
        revoked_entries = revoked_entries.filter(revoked_on__date=specific_date)
    else:
        if date_from:
            revoked_entries = revoked_entries.filter(revoked_on__gte=date_from)
        if date_to:
            revoked_entries = revoked_entries.filter(revoked_on__lte=date_to)
    
    # Apply course filter
    if course_id:
        revoked_entries = revoked_entries.filter(course_id=course_id)
    
    revoked_entries = revoked_entries.select_related('user', 'course').order_by('-revoked_on')
    
    return render(request, 'revoked_courses_list.html', {
        'revoked_entries': revoked_entries,
        'all_courses': PaidCourse.objects.all(),  # For filter display
        'filter_params': request.GET,
    })



from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth import update_session_auth_hash
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required, user_passes_test

# Restrict to superuser

@login_required
@user_passes_test(lambda u: u.is_superuser)
def change_password_view(request):
    if request.method == 'POST':
        form = PasswordChangeForm(user=request.user, data=request.POST)
        if form.is_valid():
            user = form.save()
            update_session_auth_hash(request, user)  # Keeps the user logged in
            return redirect('password_change_done')
    else:
        form = PasswordChangeForm(user=request.user)
    return render(request, 'change_password.html', {'form': form})



from django.contrib.auth.decorators import login_required
from django.shortcuts import render


@login_required
@user_passes_test(lambda u: u.is_superuser)
def password_change_done_view(request):
    return render(request, 'password_change_done.html')



from openpyxl import Workbook
from django.http import HttpResponse
from .models import NewPayment

from openpyxl import Workbook
from django.http import HttpResponse
from .models import NewPayment, Invoice, PaidCourse, RevokedAccess
from django.db.models import Count

# excel button to reports section

def export_to_excel(request):
    report_type = request.GET.get('report_type')  # manual / canceled / course / revoked
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')

    wb = Workbook()
    ws = wb.active

    if report_type == 'manual':
        payments = NewPayment.objects.filter(status='manual')
        if specific_date:
            payments = payments.filter(created_at__date=specific_date)
        else:
            if date_from:
                payments = payments.filter(created_at__gte=date_from)
            if date_to:
                payments = payments.filter(created_at__lte=date_to)
        if course_id:
            payments = payments.filter(course_id=course_id)
        payments = payments.select_related('user', 'course')
        ws.title = "Manual Access Report"
        ws.append(['Sr. No.', 'Student Name', 'Email', 'Mobile', 'Course', 'Date'])
        for idx, p in enumerate(payments, start=1):
            ws.append([
                idx,
                f"{p.user.first_name or ''} {p.user.last_name or ''}".strip(),
                p.user.email,
                p.user.mobile,
                p.course.course_title if p.course else 'N/A',
                p.created_at.strftime("%Y-%m-%d")
            ])

    elif report_type == 'canceled':
        invoices = Invoice.objects.filter(is_canceled=True)
        if specific_date:
            invoices = invoices.filter(date_created__date=specific_date)
        else:
            if date_from:
                invoices = invoices.filter(date_created__gte=date_from)
            if date_to:
                invoices = invoices.filter(date_created__lte=date_to)
        if course_id:
            invoices = invoices.filter(course_id=course_id)
        invoices = invoices.select_related('user', 'course')
        ws.title = "Canceled Invoices"
        ws.append(['Sr. No.', 'Student Name', 'Email', 'Mobile', 'Course', 'Invoice No.', 'Date'])
        for idx, inv in enumerate(invoices, start=1):
            ws.append([
                idx,
                f"{inv.user.first_name or ''} {inv.user.last_name or ''}".strip(),
                inv.user.email,
                inv.user.mobile,
                inv.course.course_title if inv.course else 'N/A',
                inv.invoice_number,
                inv.date_created.strftime("%Y-%m-%d")
            ])

    elif report_type == 'course':
        courses = PaidCourse.objects.filter(newpayment__status__in=['manual', 'success'])
        if specific_date:
            courses = courses.filter(newpayment__created_at__date=specific_date)
        else:
            if date_from:
                courses = courses.filter(newpayment__created_at__gte=date_from)
            if date_to:
                courses = courses.filter(newpayment__created_at__lte=date_to)
        if course_id:
            courses = courses.filter(id=course_id)
        courses = courses.annotate(total_enrollments=Count('newpayment')).distinct()
        ws.title = "Course Report"
        ws.append(['Sr. No.', 'Course Title', 'Course Price', 'Total Enrollments'])
        for idx, c in enumerate(courses, start=1):
            ws.append([
                idx,
                c.course_title,
                c.course_price,
                c.total_enrollments
            ])

    elif report_type == 'revoked':
        revoked = RevokedAccess.objects.all()
        if specific_date:
            revoked = revoked.filter(revoked_on__date=specific_date)
        else:
            if date_from:
                revoked = revoked.filter(revoked_on__gte=date_from)
            if date_to:
                revoked = revoked.filter(revoked_on__lte=date_to)
        if course_id:
            revoked = revoked.filter(course_id=course_id)
        revoked = revoked.select_related('user', 'course')
        ws.title = "Revoked Access List"
        ws.append(['Sr. No.', 'Student Name', 'Email', 'Mobile', 'Course', 'Revoked On'])
        for idx, r in enumerate(revoked, start=1):
            ws.append([
                idx,
                f"{r.user.first_name or ''} {r.user.last_name or ''}".strip(),
                r.user.email,
                r.user.mobile,
                r.course.course_title if r.course else 'N/A',
                r.revoked_on.strftime("%Y-%m-%d")
            ])


    elif report_type == 'enrollment_detail':
        course_id = request.GET.get('course_id')
        course = get_object_or_404(PaidCourse, id=course_id)
        enrollments = NewPayment.objects.filter(course=course, status__in=['manual', 'success']).select_related('user')

        ws.title = f"Enrollments - {course.course_title[:20]}"
        ws.append(['Sr. No.', 'Student Name', 'Email', 'Mobile', 'Course', 'Payment Status', 'Date'])

        for idx, e in enumerate(enrollments, start=1):
            ws.append([
                idx,
                f"{e.user.first_name or ''} {e.user.last_name or ''}".strip(),
                e.user.email,
                e.user.mobile,
                course.course_title,
                e.status,
                e.created_at.strftime("%Y-%m-%d")
            ])
    

    elif report_type == 'uncreated':
        payments = NewPayment.objects.filter(invoice_created=False).select_related('user', 'course')

        if specific_date:
            payments = payments.filter(created_at__date=specific_date)
        else:
            if date_from:
                payments = payments.filter(created_at__gte=date_from)
            if date_to:
                payments = payments.filter(created_at__lte=date_to)

        if course_id:
            payments = payments.filter(course_id=course_id)

        ws.title = "Uncreated Invoice Report"
        ws.append([
            'Sr. No.', 'Student Name', 'Email', 'Mobile',
            'Course', 'Transaction ID', 'Status', 'Paid Amount (₹)', 'Date'
        ])

        for idx, p in enumerate(payments, start=1):
            ws.append([
                idx,
                f"{p.user.first_name or ''} {p.user.last_name or ''}".strip(),
                p.user.email,
                p.user.mobile,
                p.course.course_title if p.course else 'N/A',
                p.txnid,
                p.status,
                p.amount,
                p.created_at.strftime("%Y-%m-%d")
            ])



            


    elif report_type == 'active':
        invoices = Invoice.objects.filter(is_canceled=False)
        if specific_date:
            invoices = invoices.filter(date_created__date=specific_date)
        else:
            if date_from:
                invoices = invoices.filter(date_created__gte=date_from)
            if date_to:
                invoices = invoices.filter(date_created__lte=date_to)
        if course_id:
            invoices = invoices.filter(course_id=course_id)
        invoices = invoices.select_related('user', 'course')

        ws.title = "Active Invoices"
        ws.append(['Sr. No.', 'Student Name', 'Email', 'Mobile', 'Course Title', 'Invoice Number', 'Paid Amount (₹)', 'Date'])

        for idx, invoice in enumerate(invoices, start=1):
            ws.append([
                idx,
                f"{invoice.user.first_name or ''} {invoice.user.last_name or ''}".strip(),
                invoice.user.email,
                invoice.user.mobile,
                invoice.course.course_title if invoice.course else 'N/A',
                invoice.invoice_number,
                invoice.paid_amount,
                invoice.date_created.strftime("%Y-%m-%d")
            ])
        
       

    else:
        ws.title = "Invalid Report"
        ws.append(['Invalid report type specified.'])

    response = HttpResponse(
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )
    response['Content-Disposition'] = f'attachment; filename={report_type}_report.xlsx'
    wb.save(response)
    return response


from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError
from .models import Category, FreeCourse, PaidCourse

@login_required
def create_category(request):
    # Check if we're editing an existing category
    edit_id = request.GET.get('edit_id')
    category = None
    
    if edit_id:
        category = get_object_or_404(Category, id=edit_id)
    
    if request.method == 'POST':
        # Check if this is an edit operation
        edit_id = request.POST.get('edit_id')
        
        if edit_id:
            # EDIT MODE - Update existing category
            category = get_object_or_404(Category, id=edit_id)
            name = request.POST.get('name').strip()
            description = request.POST.get('description')
            icon = request.FILES.get('icon')
            navbar_logo = request.FILES.get('navbar_logo')
            
            if name:
                try:
                    # Check if another category with the same name exists
                    if Category.objects.filter(name__iexact=name).exclude(id=edit_id).exists():
                        messages.error(request, f"Category '{name}' already exists.")
                    else:
                        # Update fields
                        category.name = name
                        category.description = description
                        
                        # Only update images if new ones are uploaded
                        if icon:
                            category.icon = icon
                        if navbar_logo:
                            category.navbar_logo = navbar_logo
                        
                        category.save()
                        messages.success(request, f"Category '{name}' updated successfully!")
                        return redirect('admin_view_categories')
                except IntegrityError:
                    messages.error(request, "An error occurred while updating the category.")
            else:
                messages.error(request, "Category name is required.")
        else:
            # CREATE MODE - Create new category
            name = request.POST.get('name').strip()
            description = request.POST.get('description')
            icon = request.FILES.get('icon')
            navbar_logo = request.FILES.get('navbar_logo')

            if name:
                try:
                    if Category.objects.filter(name__iexact=name).exists():
                        messages.error(request, f"Category '{name}' already exists.")
                    else:
                        Category.objects.create(
                            name=name,
                            description=description,
                            icon=icon,
                            navbar_logo=navbar_logo
                        )
                        messages.success(request, f"Category '{name}' created successfully!")
                        return redirect('admin_view_categories')
                except IntegrityError:
                    messages.error(request, "An error occurred while saving the category.")
            else:
                messages.error(request, "Category name is required.")
    
    # For GET request, pass the category object if editing
    context = {
        'category': category
    }
    return render(request, 'create_category.html', context)



from django.shortcuts import render, get_object_or_404
from .models import Category


from django.db.models import Q
from random import sample
from .models import CourseReview
from .models import Slider
from django.core.files.storage import default_storage

def view_categories(request):
    categories = Category.objects.all()
    category_data = []
    sliders = Slider.objects.all()

    for category in categories:
        free_courses = FreeCourse.objects.filter(category=category)
        paid_courses = PaidCourse.objects.filter(category=category)
        category_data.append({
            'category': category,
            'free_courses': free_courses,
            'paid_courses': paid_courses
        })

    # Flatten slider images
    slider_images = []
    for s in sliders:
        if s.image1:
            slider_images.append(s.image1.url)
        if s.image2:
            slider_images.append(s.image2.url)
        if s.image3:
            slider_images.append(s.image3.url)

    reviews_queryset = CourseReview.objects.filter(rating__gte=4)
    reviews_list = list(reviews_queryset)
    if len(reviews_list) > 3:
        reviews = sample(reviews_list, 3)
    else:
        reviews = reviews_list

    return render(request, 'categories.html', {
        'category_data': category_data,
        'reviews': reviews,
        'slider_images': slider_images,  # Pass flat list
    })

from django.shortcuts import get_object_or_404

def courses_by_category(request, category_id):
    category = get_object_or_404(Category, id=category_id)
    courses = PaidCourse.objects.filter(category=category).order_by('-id')
    return render(request, 'courses_by_category.html', {
        'category': category,
        'courses': courses
    })
    






from django.shortcuts import render, get_object_or_404
from .models import Category, FreeCourse, PaidCourse

def category_detail(request, category_id):
    category = get_object_or_404(Category, id=category_id)
    free_courses = FreeCourse.objects.filter(category=category)
    paid_courses = PaidCourse.objects.filter(category=category)
    
    return render(request, 'category_detail.html', {
        'category': category,
        'free_courses': free_courses,
        'paid_courses': paid_courses
    })



from django.shortcuts import get_object_or_404, render
from .models import Category, FreeCourse, PaidCourse

def free_courses_by_category(request, category_id):
    category = get_object_or_404(Category, id=category_id)
    courses = FreeCourse.objects.filter(category=category)
    return render(request, 'free_courses_by_category.html', {
        'category': category,
        'courses': courses  # ✅ matches HTML
    })

def paid_courses_by_category(request, category_id):
    category = get_object_or_404(Category, id=category_id)
    courses = PaidCourse.objects.filter(category=category)
    return render(request, 'paid_courses_by_category.html', {
        'category': category,
        'courses': courses  # ✅ matches HTML
    })



from django.contrib.auth.decorators import login_required
from django.shortcuts import render

from .models import PaidCourse, CompletedContent, CourseContent

@login_required
def certificate_download_page(request):
    user = request.user
    completed_courses = []

    # All paid courses purchased by user
    user_courses = PaidCourse.objects.filter(newpayment__user=user, newpayment__status__in=["success", "manual"]).distinct()

    for course in user_courses:
        total_content = CourseContent.objects.filter(course=course).count()
        completed_count = CompletedContent.objects.filter(user=user, course=course).count()

        if total_content > 0 and completed_count == total_content:
            completed_courses.append(course)

    return render(request, 'certificate_download.html', {'completed_courses': completed_courses})


from django.shortcuts import get_object_or_404

from django.template.loader import render_to_string
from django.http import HttpResponse
from .models import PaidCourse, CourseProgress

from django.shortcuts import render, get_object_or_404
from django.http import HttpResponse
from .models import PaidCourse, CourseProgress

@login_required
def view_certificate(request, course_id):
    course = get_object_or_404(PaidCourse, id=course_id)
    user = request.user

    # Check course progress
    progress = CourseProgress.objects.filter(user=user, course=course).first()
    if not progress or not progress.completed:
        return HttpResponse("You must complete the course to view the certificate.", status=403)

    return render(request, 'certificate_template.html', {'user': user, 'course': course})



from django.shortcuts import render
from .models import Invoice, PaidCourse
from django.shortcuts import render
from .models import Invoice, PaidCourse
from datetime import datetime

from datetime import datetime
from django.shortcuts import render
from django.db.models import Q
from .models import Invoice, PaidCourse

from datetime import datetime
from django.shortcuts import render
from .models import Invoice, PaidCourse



from datetime import datetime, timedelta
from django.shortcuts import render
from django.contrib import messages
from .models import Invoice, PaidCourse

@login_required
def active_invoice_report(request):
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')

    # Start with active invoices (not canceled)
    invoices = Invoice.objects.filter(is_canceled=False)

    # Apply specific date filter
    if specific_date:
        try:
            specific_date_obj = datetime.strptime(specific_date, "%Y-%m-%d").date()
            next_day = specific_date_obj + timedelta(days=1)
            invoices = invoices.filter(
                date_created__gte=specific_date_obj,
                date_created__lt=next_day
            )
        except ValueError:
            messages.error(request, "Invalid date format. Please use YYYY-MM-DD.")
    
    # Apply date range filters if no specific date
    else:
        if date_from:
            try:
                date_from_obj = datetime.strptime(date_from, "%Y-%m-%d").date()
                invoices = invoices.filter(date_created__gte=date_from_obj)
            except ValueError:
                messages.error(request, "Invalid 'from' date format. Please use YYYY-MM-DD.")

        if date_to:
            try:
                date_to_obj = datetime.strptime(date_to, "%Y-%m-%d").date()
                # Include the entire end date by adding 1 day
                next_day = date_to_obj + timedelta(days=1)
                invoices = invoices.filter(date_created__lt=next_day)
            except ValueError:
                messages.error(request, "Invalid 'to' date format. Please use YYYY-MM-DD.")

    # Filter by course
    if course_id:
        invoices = invoices.filter(course_id=course_id)

    all_courses = PaidCourse.objects.all()

    return render(request, 'admin_active_invoice_report.html', {
        'invoices': invoices,
        'all_courses': all_courses,
        'filter_params': {
            'date_from': date_from or '',
            'date_to': date_to or '',
            'specific_date': specific_date or '',
            'course': course_id or '',
        },
    })


@login_required
def admin_view_categories(request):
    categories = Category.objects.all()
    category_data = []

    for category in categories:
        free_courses = FreeCourse.objects.filter(category=category)[:3]
        paid_courses = PaidCourse.objects.filter(category=category)[:3]
        category_data.append({
            'category': category,
            'free_courses': free_courses,
            'paid_courses': paid_courses
        })

    return render(request, 'admin_view_categories.html', {'category_data': category_data})

@login_required
def delete_category(request, id):
    category = get_object_or_404(Category, id=id)
    category_name = category.name
    category.delete()
    messages.success(request, f"Category '{category_name}' deleted successfully.")
    return redirect('admin_view_categories')


from django.utils.timezone import now
from .models import PaidCourse, Coupon
from decimal import Decimal
from django.utils.dateparse import parse_datetime


@login_required
def add_to_cart(request, course_id):
    # ensure stored ids are ints
    cart = request.session.get('cart', [])
    course_id = int(course_id)
    if course_id not in cart:
        cart.append(course_id)
        request.session['cart'] = cart
        messages.success(request, "Course added to cart.")
    else:
        messages.info(request, "Course already in your cart.")
    # redirect user to cart page (you can change to display_paid_content if preferred)
    return redirect('view_cart')


from decimal import Decimal
from django.shortcuts import render, redirect
from django.utils.timezone import now
from .models import PaidCourse, Coupon

def view_cart(request):
    buy_now_id = request.GET.get('buy_now')  # check if buy now triggered

    if buy_now_id:
        # Show only that course in the cart
        try:
            buy_now_course = PaidCourse.objects.get(id=buy_now_id)
            courses = [buy_now_course]
            cart = [buy_now_course.id]
        except PaidCourse.DoesNotExist:
            courses = []
            cart = []
    else:
        # Normal cart behavior
        cart = request.session.get('cart', [])
        courses = list(PaidCourse.objects.filter(id__in=cart))

    subtotal = sum(course.course_price for course in courses)
    subtotal = Decimal(subtotal)

    applicable_coupons = []
    non_applicable_coupons = []

    all_coupons = Coupon.objects.all()
    today = now()

    for coupon in all_coupons:
        valid = (
            coupon.active and
            coupon.valid_from <= today <= coupon.valid_to and
            subtotal >= coupon.min_amount and
            (coupon.courses.count() == 0 or coupon.courses.filter(id__in=[c.id for c in courses]).exists())
        )
        if valid:
            applicable_coupons.append(coupon)
        else:
            non_applicable_coupons.append(coupon)

    discount_amount = Decimal(0)
    applied_coupon = None

    if request.method == "POST":
        selected_coupon_id = request.POST.get("selected_coupon")
        if selected_coupon_id:
            try:
                coupon = Coupon.objects.get(id=selected_coupon_id)
                if coupon in applicable_coupons:
                    discount_amount = subtotal * Decimal(coupon.discount_percent) / Decimal(100)
                    applied_coupon = coupon
                else:
                    request.session['coupon_error'] = "Selected coupon is not valid."
            except Coupon.DoesNotExist:
                request.session['coupon_error'] = "Coupon not found."

    total = subtotal - discount_amount

    context = {
        "courses": courses,
        "subtotal": subtotal,
        "total": total,
        "discount_amount": discount_amount,
        "applied_coupon": applied_coupon,
        "applicable_coupons": applicable_coupons,
        "non_applicable_coupons": non_applicable_coupons,
        "error": request.session.pop('coupon_error', None),
        "buy_now": bool(buy_now_id)
    }
    return render(request, "cart.html", context)


@login_required
def create_coupon(request):
    if request.method == "POST":
        code = (request.POST.get("code") or "").strip()
        discount_percent = int(request.POST.get("discount_percent") or 0)
        active = request.POST.get("active") == "on"
        valid_from_str = request.POST.get("valid_from")
        valid_to_str = request.POST.get("valid_to")
        min_amount = Decimal(request.POST.get("min_amount") or "0.00")

        valid_from = parse_datetime(valid_from_str) or timezone.now()
        valid_to = parse_datetime(valid_to_str) or timezone.now()

        coupon = Coupon.objects.create(
            code=code,
            discount_percent=discount_percent,
            min_amount=min_amount,
            valid_from=valid_from,
            valid_to=valid_to,
            active=active
        )

        # Allow attaching by course_code instead of ID
        course_codes = (request.POST.get("course_codes") or "").strip()
        if course_codes:
            codes = [x.strip() for x in course_codes.split(",") if x.strip()]
            coupon.courses.set(PaidCourse.objects.filter(course_code__in=codes))

        messages.success(request, "Coupon created.")
        return redirect('coupon_list')

    return render(request, "create_coupon.html")

from django.utils import timezone

@login_required
def coupon_list(request):
    now = timezone.now()

    # Update expired coupons
    Coupon.objects.filter(valid_to__lt=now, active=True).update(active=False)

    coupons = Coupon.objects.all().order_by('-id')
    return render(request, "coupon_list.html", {"coupons": coupons})



from django.shortcuts import get_object_or_404, redirect
from django.contrib import messages

@login_required
def delete_coupon(request, coupon_id):
    coupon = get_object_or_404(Coupon, id=coupon_id)
    coupon.delete()
    messages.success(request, f"Coupon '{coupon.code}' deleted successfully.")
    return redirect('coupon_list')



from django.shortcuts import redirect, get_object_or_404

def remove_from_cart(request, course_id):
    cart = request.session.get('cart', [])
    if course_id in cart:
        cart.remove(course_id)
        request.session['cart'] = cart
    return redirect('view_cart')



from django.shortcuts import render, redirect, get_object_or_404
from django.core.files.storage import default_storage
from .models import Slider

def upload_slider(request):
    if request.method == 'POST':
        image1 = request.FILES.get('image1')
        image2 = request.FILES.get('image2')
        image3 = request.FILES.get('image3')

        # Always work with the latest slider row (or create if none exists)
        slider, created = Slider.objects.get_or_create(id=1)  # you can fix one row for all slider images

        if image1:
            slider.image1 = image1
        if image2:
            slider.image2 = image2
        if image3:
            slider.image3 = image3

        slider.save()
        return redirect('upload_slider')

    sliders = Slider.objects.all()
    return render(request, 'upload_slider.html', {'sliders': sliders})



def delete_slider_image(request, slider_id, image_field):
    slider = get_object_or_404(Slider, id=slider_id)
    image = getattr(slider, image_field)

    if image:
        # Delete from storage
        if default_storage.exists(image.name):
            default_storage.delete(image.name)

        # Remove from model
        setattr(slider, image_field, None)
        slider.save()

    return redirect('upload_slider')


@login_required
def uncreated_invoice_report(request):
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    specific_date = request.GET.get('specific_date')
    course_id = request.GET.get('course')

    # Base queryset → Payments without invoice
    payments = NewPayment.objects.filter(invoice_created=False)

    # Apply specific date filter
    if specific_date:
        try:
            specific_date_obj = datetime.strptime(specific_date, "%Y-%m-%d").date()
            next_day = specific_date_obj + timedelta(days=1)
            payments = payments.filter(
                created_at__gte=specific_date_obj,
                created_at__lt=next_day
            )
        except ValueError:
            messages.error(request, "Invalid date format. Please use YYYY-MM-DD.")

    else:
        # Apply date_from filter
        if date_from:
            try:
                date_from_obj = datetime.strptime(date_from, "%Y-%m-%d").date()
                payments = payments.filter(created_at__gte=date_from_obj)
            except ValueError:
                messages.error(request, "Invalid 'from' date format. Please use YYYY-MM-DD.")

        # Apply date_to filter
        if date_to:
            try:
                date_to_obj = datetime.strptime(date_to, "%Y-%m-%d").date()
                next_day = date_to_obj + timedelta(days=1)
                payments = payments.filter(created_at__lt=next_day)
            except ValueError:
                messages.error(request, "Invalid 'to' date format. Please use YYYY-MM-DD.")

    # Filter by course
    if course_id:
        payments = payments.filter(course_id=course_id)

    all_courses = PaidCourse.objects.all()

    return render(request, 'admin_uncreated_invoice_report.html', {
        'payments': payments,
        'all_courses': all_courses,
        'filter_params': {
            'date_from': date_from or '',
            'date_to': date_to or '',
            'specific_date': specific_date or '',
            'course': course_id or '',
        },
    })


from django.http import JsonResponse
from django.db.models import Q
from django.urls import reverse

def search_courses_api(request):
    """
    Live autocomplete API for searching Free and Paid courses with category details.
    """
    query = request.GET.get('q', '').strip()
    if not query or len(query) < 1:
        return JsonResponse({'results': []})

    results = []

    # Search Free Courses
    free_courses = FreeCourse.objects.filter(
        Q(title__icontains=query) |
        Q(description__icontains=query) |
        Q(category__name__icontains=query)
    ).select_related('category')[:8]

    for course in free_courses:
        cat_name = course.category.name if course.category else 'General'
        thumb = course.thumbnail.url if course.thumbnail else None
        try:
            url = reverse('free_course_detail', args=[course.id])
        except Exception:
            url = f"/free-courses/{course.id}/"

        results.append({
            'id': course.id,
            'title': course.title,
            'type': 'Free',
            'category': cat_name,
            'price': 'Free',
            'thumbnail': thumb,
            'url': url
        })

    # Search Paid Courses
    paid_courses = PaidCourse.objects.filter(
        Q(course_title__icontains=query) |
        Q(description__icontains=query) |
        Q(category__name__icontains=query)
    ).select_related('category')[:8]

    for course in paid_courses:
        cat_name = course.category.name if course.category else 'General'
        thumb = course.thumbnail.url if course.thumbnail else None
        try:
            url = reverse('display_paid_content', args=[course.id])
        except Exception:
            url = f"/display_paid_content/{course.id}/"

        results.append({
            'id': course.id,
            'title': course.course_title,
            'type': 'Premium',
            'category': cat_name,
            'price': f'₹{course.course_price}',
            'thumbnail': thumb,
            'url': url
        })

    return JsonResponse({'results': results})


@login_required
@user_passes_test(lambda u: u.is_superuser)
def email_settings(request):
    from django.core.exceptions import ValidationError as DjangoValidationError
    from django.core.validators import validate_email
    from django.shortcuts import get_object_or_404
    from .email_utils import get_active_email_config, send_configured_email
    from .models import EmailConfiguration

    edit_config = None
    edit_id = request.GET.get('edit')
    if edit_id:
        edit_config = get_object_or_404(EmailConfiguration, id=edit_id)

    if request.method == 'POST':
        action = request.POST.get('action', 'save')

        if action == 'activate':
            config_id = request.POST.get('config_id')
            cfg = get_object_or_404(EmailConfiguration, id=config_id)
            EmailConfiguration.objects.exclude(pk=cfg.pk).update(is_active=False)
            cfg.is_active = True
            cfg.save()
            messages.success(request, f"Activated sender email: {cfg.email}")
            return redirect('email_settings')

        if action == 'delete':
            config_id = request.POST.get('config_id')
            cfg = get_object_or_404(EmailConfiguration, id=config_id)
            was_active = cfg.is_active
            deleted_email = cfg.email
            cfg.delete()
            if was_active:
                next_cfg = EmailConfiguration.objects.order_by('-updated_at', '-id').first()
                if next_cfg:
                    next_cfg.is_active = True
                    next_cfg.save()
            messages.success(request, f"Removed email configuration for {deleted_email}.")
            return redirect('email_settings')

        if action == 'test':
            active_cfg = get_active_email_config()
            test_recipient = (
                request.POST.get('test_email', '').strip()
                or active_cfg['from_email']
                or request.user.email
            )
            try:
                validate_email(test_recipient)
            except DjangoValidationError:
                messages.error(request, "Please enter a valid test recipient email address.")
                return redirect('email_settings')

            sent, err = send_configured_email(
                subject='ProfitMax LMS - SMTP Configuration Test',
                message=(
                    f"This is a test email from ProfitMax LMS.\n\n"
                    f"Sender: {active_cfg['from_email']}\n"
                    f"SMTP Host: {active_cfg['host']}:{active_cfg['port']}\n"
                    f"Source: {active_cfg['source']}"
                ),
                recipient_list=[test_recipient],
            )
            if sent:
                messages.success(
                    request,
                    f"Test email sent successfully from {active_cfg['from_email']} to {test_recipient}."
                )
            else:
                messages.error(request, f"SMTP test failed: {err}")
            return redirect('email_settings')

        # Default action: save / update sender email and app password
        config_id = request.POST.get('config_id', '').strip()
        email = request.POST.get('email', '').strip()
        sender_name = request.POST.get('sender_name', 'ProfitMax Academy').strip() or 'ProfitMax Academy'
        app_password = request.POST.get('app_password', '').strip()
        smtp_host = request.POST.get('smtp_host', 'smtp.gmail.com').strip() or 'smtp.gmail.com'
        smtp_port_raw = request.POST.get('smtp_port', '587').strip() or '587'
        use_tls = 'use_tls' in request.POST

        try:
            validate_email(email)
        except DjangoValidationError:
            messages.error(request, "Please enter a valid sender email address.")
            return redirect('email_settings')

        try:
            smtp_port = int(smtp_port_raw)
            if not (1 <= smtp_port <= 65535):
                raise ValueError
        except ValueError:
            messages.error(request, "SMTP port must be a valid number between 1 and 65535.")
            return redirect('email_settings')

        if config_id:
            cfg = get_object_or_404(EmailConfiguration, id=config_id)
            cfg.email = email
            cfg.sender_name = sender_name
            cfg.smtp_username = None
            if app_password:
                cfg.app_password = app_password
            elif not cfg.app_password:
                messages.error(request, "App Password is required.")
                return redirect('email_settings')
            cfg.smtp_host = smtp_host
            cfg.smtp_port = smtp_port
            cfg.use_tls = use_tls
            cfg.is_active = True
            cfg.last_error = None
            cfg.save()
        else:
            if not app_password:
                messages.error(request, "App Password is required.")
                return redirect('email_settings')
            cfg = EmailConfiguration.objects.create(
                email=email,
                sender_name=sender_name,
                smtp_username=None,
                app_password=app_password,
                smtp_host=smtp_host,
                smtp_port=smtp_port,
                use_tls=use_tls,
                is_active=True,
                last_error=None,
            )

        EmailConfiguration.objects.exclude(pk=cfg.pk).update(is_active=False)

        if 'test_after_save' in request.POST:
            verify_recipient = (request.user.email or '').strip() or cfg.email
            sent, err = send_configured_email(
                subject='ProfitMax Academy - Email Configuration Verified',
                message=(
                    f"Hello,\n\n"
                    f"Your LMS sender email ({cfg.email}) via {cfg.smtp_host}:{cfg.smtp_port} "
                    f"is configured and working.\n\n"
                    f"Regards,\nProfitMax Academy Team"
                ),
                recipient_list=[verify_recipient],
            )
            if sent:
                messages.success(request, f"Saved & verified! Test email sent to {verify_recipient}.")
            else:
                messages.warning(
                    request,
                    f"Configuration saved for {cfg.email}, but the test send failed: {err}"
                )
        else:
            messages.success(request, f"Email configuration saved and activated for {cfg.email}.")

        return redirect('email_settings')

    configs = EmailConfiguration.objects.order_by('-is_active', '-updated_at', '-id')
    active_config = get_active_email_config()
    return render(
        request,
        'email_settings.html',
        {
            'configs': configs,
            'active_config': active_config,
            'edit_config': edit_config,
        },
    )
