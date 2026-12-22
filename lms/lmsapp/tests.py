import smtplib
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from .email_utils import get_active_email_config, send_configured_email
from .models import EmailConfiguration

User = get_user_model()


class EmailConfigurationTests(TestCase):
    def test_falls_back_to_settings_when_db_empty(self):
        with override_settings(
            EMAIL_HOST='smtp.gmail.com',
            EMAIL_PORT=587,
            EMAIL_USE_TLS=True,
            EMAIL_HOST_USER='fallback@gmail.com',
            EMAIL_HOST_PASSWORD='fallback-password',
            DEFAULT_FROM_EMAIL='fallback@gmail.com',
        ):
            cfg = get_active_email_config()
            self.assertEqual(cfg['source'], 'settings')
            self.assertEqual(cfg['from_email'], 'fallback@gmail.com')
            self.assertEqual(cfg['password'], 'fallback-password')

    def test_active_db_config_overrides_settings(self):
        EmailConfiguration.objects.create(
            email='inactive@gmail.com',
            app_password='oldpassword1234',
            is_active=False,
        )
        active = EmailConfiguration.objects.create(
            email='active@gmail.com',
            app_password='abcd efgh ijkl mnop',
            is_active=True,
        )
        cfg = get_active_email_config()
        self.assertEqual(cfg['source'], 'database')
        self.assertEqual(cfg['config_obj'].id, active.id)
        self.assertEqual(cfg['from_email'], 'active@gmail.com')
        self.assertEqual(cfg['password'], 'abcdefghijklmnop')

    @patch('lmsapp.email_utils.EmailMultiAlternatives')
    @patch('lmsapp.email_utils.get_connection')
    def test_gmail_display_name_and_port_465_ssl(self, mock_conn, mock_email_cls):
        EmailConfiguration.objects.create(
            email='sender@gmail.com',
            sender_name='ProfitMax Academy',
            app_password='abcd efgh ijkl mnop',
            smtp_host='smtp.gmail.com',
            smtp_port=465,
            use_tls=True,
            is_active=True,
        )
        mock_email_cls.return_value.send.return_value = 1
        ok, _ = send_configured_email('OTP', 'Code 1234', ['user@example.com'])
        self.assertTrue(ok)
        self.assertTrue(mock_conn.call_args.kwargs['use_ssl'])
        self.assertFalse(mock_conn.call_args.kwargs['use_tls'])
        self.assertEqual(mock_conn.call_args.kwargs['password'], 'abcdefghijklmnop')
        self.assertEqual(
            mock_email_cls.call_args.kwargs['from_email'],
            'ProfitMax Academy <sender@gmail.com>',
        )

    @patch('lmsapp.email_utils.EmailMultiAlternatives')
    @patch('lmsapp.email_utils.get_connection')
    def test_send_configured_email_success_clears_error(self, mock_conn, mock_email_cls):
        cfg = EmailConfiguration.objects.create(
            email='sender@gmail.com',
            sender_name='ProfitMax Academy',
            app_password='abcd efgh ijkl mnop',
            is_active=True,
            last_error='Previous error',
        )
        mock_email_cls.return_value.send.return_value = 1

        ok, err = send_configured_email(
            'Test',
            'Hello',
            ['to@example.com'],
            html_message='<p>Hello</p>',
        )
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(
            mock_email_cls.call_args.kwargs['from_email'],
            'ProfitMax Academy <sender@gmail.com>',
        )
        self.assertEqual(
            mock_email_cls.call_args.kwargs['reply_to'],
            ['sender@gmail.com'],
        )
        mock_email_cls.return_value.attach_alternative.assert_called_once_with(
            '<p>Hello</p>',
            'text/html',
        )
        cfg.refresh_from_db()
        self.assertIsNone(cfg.last_error)
        self.assertIsNotNone(cfg.last_checked_at)

    @patch('lmsapp.email_utils.EmailMultiAlternatives')
    @patch('lmsapp.email_utils.get_connection')
    def test_send_configured_email_quota_error_recorded(self, mock_conn, mock_email_cls):
        cfg = EmailConfiguration.objects.create(
            email='sender@gmail.com',
            app_password='abcd efgh ijkl mnop',
            is_active=True,
        )
        mock_email_cls.return_value.send.side_effect = smtplib.SMTPDataError(
            550, b'5.4.5 Daily user sending limit exceeded'
        )

        ok, err = send_configured_email('Test', 'Hello', ['to@example.com'])
        self.assertFalse(ok)
        self.assertIn('Daily sending limit exceeded', err)
        cfg.refresh_from_db()
        self.assertIn('5.4.5', cfg.last_error)


class SignupAndPasswordResetFailureHandlingTests(TestCase):
    @patch('captcha.fields.CaptchaField.clean', return_value='ABCD')
    @patch('lmsapp.views.send_otp_email', return_value=(False, 'Daily Gmail sending limit exceeded'))
    def test_signup_does_not_redirect_to_verify_otp_when_email_fails(self, mock_send, mock_captcha):
        resp = self.client.post(
            reverse('signup'),
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'email': 'jane@example.com',
                'mobile': '9876543210',
                'password': 'StrongPassword123',
                'confirm_password': 'StrongPassword123',
                'captcha_0': 'dummy',
                'captcha_1': 'ABCD',
            },
        )
        self.assertRedirects(resp, reverse('signup'), fetch_redirect_response=False)
        self.assertNotIn('otp_code', self.client.session)
        self.assertNotIn('signup_data', self.client.session)

    @patch('captcha.fields.CaptchaField.clean', return_value='ABCD')
    @patch('lmsapp.views.send_otp_email', return_value=(True, None))
    def test_signup_redirects_to_verify_otp_when_email_succeeds(self, mock_send, mock_captcha):
        resp = self.client.post(
            reverse('signup'),
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'email': 'jane@example.com',
                'mobile': '9876543210',
                'password': 'StrongPassword123',
                'confirm_password': 'StrongPassword123',
                'captcha_0': 'dummy',
                'captcha_1': 'ABCD',
            },
        )
        self.assertRedirects(resp, reverse('verify_otp'), fetch_redirect_response=False)
        self.assertIn('otp_code', self.client.session)
        self.assertIn('signup_data', self.client.session)

    @patch('lmsapp.email_utils.send_configured_email', return_value=(False, 'SMTP failed'))
    def test_password_reset_handles_email_failure_gracefully(self, mock_send):
        User.objects.create_user(
            email='student@example.com',
            mobile='9876543211',
            password='Password123',
        )
        resp = self.client.post(reverse('password_reset'), {'email': 'student@example.com'})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Unable to send password reset email')

    @patch('lmsapp.email_utils.send_configured_email', return_value=(True, None))
    def test_verify_otp_notifies_lmstechmax_admin_email(self, mock_send):
        session = self.client.session
        session['signup_data'] = {
            'email': 'newstudent@example.com',
            'mobile': '9876543212',
            'first_name': 'New',
            'last_name': 'Student',
            'password': 'StrongPassword123',
        }
        session['otp_code'] = '1234'
        session.save()

        resp = self.client.post(reverse('verify_otp'), {'otp': '1234'})
        self.assertEqual(resp.status_code, 200)
        recipients = [call.kwargs.get('recipient_list') or call.args[2] for call in mock_send.call_args_list]
        self.assertIn(['newstudent@example.com'], recipients)
        self.assertIn(['lmstechmax@gmail.com'], recipients)
        self.assertNotIn(['lmsprofitmaxacademy@gmail.com'], recipients)

    @patch('lmsapp.email_utils.send_configured_email', return_value=(True, None))
    def test_send_otp_email_personalizes_name_and_avoids_spam_phrases(self, mock_send):
        from .views import send_otp_email

        ok, err = send_otp_email('student@example.com', '4321', first_name='Sakshi')
        self.assertTrue(ok)
        self.assertIsNone(err)
        subject, body, recipients = mock_send.call_args.args
        self.assertEqual(subject, 'Complete your ProfitMax Academy registration')
        self.assertIn('Hello Sakshi,', body)
        self.assertIn('4321', body)
        self.assertNotIn('Verification Code', subject)
        self.assertEqual(recipients, ['student@example.com'])


class EmailSettingsViewTests(TestCase):
    def setUp(self):
        self.superuser = User.objects.create_superuser(
            email='admin@example.com',
            password='AdminPassword123',
            mobile='9999999999',
        )
        self.subadmin = User.objects.create_user(
            email='subadmin@example.com',
            password='SubPassword123',
            mobile='8888888888',
            is_subadmin=True,
        )

    def test_subadmin_cannot_access_email_settings(self):
        self.client.force_login(self.subadmin)
        resp = self.client.get(reverse('email_settings'))
        self.assertEqual(resp.status_code, 302)

    def test_superuser_can_view_save_activate_and_delete(self):
        self.client.force_login(self.superuser)

        # GET page and check sidebar link placement
        resp = self.client.get(reverse('email_settings'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Email SMTP Settings')
        self.assertContains(resp, '/email-settings/')

        # Save new Gmail email config
        resp = self.client.post(
            reverse('email_settings'),
            {
                'action': 'save',
                'email': 'first@gmail.com',
                'sender_name': 'ProfitMax Academy',
                'app_password': 'aaaa bbbb cccc dddd',
                'smtp_host': 'smtp.gmail.com',
                'smtp_port': '587',
                'use_tls': 'on',
            },
        )
        self.assertRedirects(resp, reverse('email_settings'))
        first = EmailConfiguration.objects.get(email='first@gmail.com')
        self.assertTrue(first.is_active)
        self.assertEqual(first.effective_username(), 'first@gmail.com')

        # Add second config — becomes active, first deactivated
        self.client.post(
            reverse('email_settings'),
            {
                'action': 'save',
                'email': 'second@gmail.com',
                'app_password': 'eeee ffff gggg hhhh',
                'smtp_host': 'smtp.gmail.com',
                'smtp_port': '587',
                'use_tls': 'on',
            },
        )
        first.refresh_from_db()
        second = EmailConfiguration.objects.get(email='second@gmail.com')
        self.assertFalse(first.is_active)
        self.assertTrue(second.is_active)

        # Activate first again
        self.client.post(
            reverse('email_settings'),
            {'action': 'activate', 'config_id': first.id},
        )
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertTrue(first.is_active)
        self.assertFalse(second.is_active)

        # Delete second
        self.client.post(
            reverse('email_settings'),
            {'action': 'delete', 'config_id': second.id},
        )
        self.assertFalse(EmailConfiguration.objects.filter(id=second.id).exists())

    @patch('lmsapp.email_utils.send_configured_email', return_value=(True, None))
    def test_superuser_can_send_test_email(self, mock_send):
        self.client.force_login(self.superuser)
        resp = self.client.post(
            reverse('email_settings'),
            {'action': 'test', 'test_email': 'verify@example.com'},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Test email sent successfully')
