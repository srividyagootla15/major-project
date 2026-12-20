from django.shortcuts import render

# Create your views here.
from django.shortcuts import render, HttpResponse
from django.contrib import messages
from Users.models import Register,ScanResult


# Create your views here.
def AdminLoginCheck(request):
    if request.method == 'POST':
        usrid = request.POST.get('username')
        pswd = request.POST.get('password')

        print("Admin Login:", usrid, pswd)

        if usrid == 'admin' and pswd == 'admin':

            # 🔥 STORE SESSION
            request.session['admin_id'] = usrid

            # 🔥 REDIRECT (IMPORTANT)
            return redirect('admin_home')

        else:
            messages.error(request, 'Please Check Your Login Details')

    return render(request, 'adminlogin.html')

def AdminHome(request):
    data = Register.objects.all()
    return render(request, 'admins/AdminHome.html',{'data': data})


def RegisterUsersView(request):
    data = Register.objects.all()
    return render(request, 'admins/viewregisterusers.html', {'data': data})

def history(request):
    scans = ScanResult.objects.all()
    return render(request, 'admins/history.html', {'scans': scans})


def ActivaUsers(request):
    if request.method == 'GET':
        id = request.GET.get('uid')
        status = 'activated'
        print("PID = ", id, status)
        Register.objects.filter(id=id).update(status=status)
        data = Register.objects.all()
        return render(request, 'admins/viewregisterusers.html', {'data': data})


def DeleteUsers(request):
    if request.method == 'GET':
        id = request.GET.get('uid')
        status = 'activated'
        print("PID = ", id, status)
        Register.objects.filter(id=id).delete()
        data =Register.objects.all()
        return render(request, 'admins/viewregisterusers.html', {'data': data})



