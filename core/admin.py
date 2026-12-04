from django.contrib import admin
from .models import CustomerProfile, AdminAccount, AdminPasswordResetOTP,Driver,Booking,Taxi,UserPasswordResetOTP,DriverPasswordResetOTP

# Register your models here.

#Let's register an CustomerProfile model to the admin site
admin.site.register(CustomerProfile)
admin.site.register(AdminAccount)
admin.site.register(AdminPasswordResetOTP)
admin.site.register(Driver)
admin.site.register(Booking)
admin.site.site_header = "Taxi Booking System Admin"
