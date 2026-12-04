
from django.urls import path
from . import views

urlpatterns = [
    path('', views.landing_page, name='landing_page'),
    path('login/', views.login_view, name='login'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('user-dashboard/', views.user_dashboard, name='user_dashboard'),
    path('admin-register/', views.admin_register, name='admin_register'),
    path('admin-login/', views.admin_login, name='admin_login'),
    path('admin-forgot-password/',views.admin_forgot_password,name='admin_forgot_password'),
    path('admin-verify-otp/',views.admin_verify_otp,name='admin_verify_otp'),
    path('admin-reset-password/',views.admin_reset_password,name='admin_reset_password'),
    path('manage-taxi/add/', views.admin_add_taxi, name='admin_add_taxi'),
    path('manage-taxi/', views.admin_taxi_list, name='admin_taxi_list'),
    path('manage-taxi/view/<int:taxi_id>/',views.admin_view_taxi,name='admin_view_taxi'),
    path('manage-taxi/edit/<int:taxi_id>/',views.admin_edit_taxi,name='admin_edit_taxi'),
    path('manage-taxi/delete/<int:taxi_id>/',views.admin_delete_taxi,name='admin_delete_taxi'),
    path('taxi-details/<int:taxi_id>/',views.taxi_details,name='taxi_details'),
    
    path('book-taxi/<int:taxi_id>/',views.book_taxi,name='book_taxi'),

    path('drivers/', views.drivers_page, name='drivers'),
    path('drivers/<int:driver_id>/',views.driver_detail,name='driver_detail'),
    path('drivers/add/',views.add_driver,name='add_driver'),
    path('drivers/<int:driver_id>/delete/',views.delete_driver,name='delete_driver'),
    # driver_profile
    path('drivers/<int:driver_id>/profile/', views.driver_profile, name='driver_profile'),
    path('users/', views.users_page, name='users'),
    path('bookings/', views.bookings_page, name='bookings'),
    path('user-list/', views.user_list, name='user_list'),
    path('user-detail/<int:user_id>/',views.user_detail,name='user_detail'),
    path('add-customer/', views.add_customer, name='add_customer'),
    path('user-register/', views.user_register, name='user_register'),
    path('search-taxis/', views.search_taxis, name='search_taxis'),
    #user_forgot_password
    path('user-forgot-password/',views.user_forgot_password,name='user_forgot_password'),
    path('user-verify-otp/',views.user_verify_otp,name='user_verify_otp'),
    path('driver-register/',views.driver_register,name='driver_register'),
    path('driver-login/', views.driver_login, name='driver_login'),
    path('driver-forgot-password/',views.driver_forgot_password,name='driver_forgot_password'),
    path('driver-dashboard/',views.driver_dashboard,name='driver_dashboard'),
    path('driver-verify-otp/',views.driver_verify_otp,name='driver_verify_otp'),
    path('driver-reset-password/',views.driver_reset_password,name='driver_reset_password'),
    path('logout/', views.logout_view, name='logout'),
    path('driver-logout/', views.driver_logout, name='driver_logout'),

]
