let generatedOTP = null;

document.addEventListener('DOMContentLoaded', function () {
  const sendOtpBtn = document.querySelector('.btn[type="button"]');
  const loginForm = document.querySelector('form');

  sendOtpBtn.addEventListener('click', function () {
    const aadhaar = document.getElementById('aadhaar').value.trim();
    const mobile = document.getElementById('mobile').value.trim();

    if (!/^\d{12}$/.test(aadhaar)) {
      alert("Please enter a valid 12-digit Aadhaar number.");
      return;
    }

    if (!/^\d{10}$/.test(mobile)) {
      alert("Please enter a valid 10-digit mobile number.");
      return;
    }

    // Simulate OTP generation
    generatedOTP = Math.floor(100000 + Math.random() * 900000); // 6-digit OTP
    alert(OTP sent to ${mobile}: ${generatedOTP} (Simulated)); // Simulate SMS
  });

  loginForm.addEventListener('submit', function (event) {
    event.preventDefault();

    const enteredOtp = document.getElementById('otp').value.trim();

    if (!generatedOTP) {
      alert("Please click 'Send OTP' first.");
      return;
    }

    if (enteredOtp === generatedOTP.toString()) {
      alert("Login successful!");
      window.location.href = "home.html";
    } else {
      alert("Invalid OTP. Please try again.");
    }
  });
});