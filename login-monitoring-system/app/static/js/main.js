// Small shared behaviours. No inline JavaScript is used anywhere (CSP forbids it).
document.addEventListener('DOMContentLoaded', function () {
  var toggle = document.getElementById('nav-toggle');
  var sidebar = document.getElementById('sidebar');
  if (toggle && sidebar) {
    toggle.addEventListener('click', function () { sidebar.classList.toggle('open'); });
  }

  // Dismiss buttons on flash messages
  document.querySelectorAll('.flash .close').forEach(function (btn) {
    btn.addEventListener('click', function () { btn.parentElement.remove(); });
  });

  // <form data-confirm="Are you sure?"> asks before submitting
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
      if (!window.confirm(form.dataset.confirm)) e.preventDefault();
    });
  });

  // <form data-autosubmit>: selects/dates submit on change, the search box after a pause
  document.querySelectorAll('form[data-autosubmit]').forEach(function (form) {
    form.querySelectorAll('select, input[type=date]').forEach(function (el) {
      el.addEventListener('change', function () { form.submit(); });
    });
    var search = form.querySelector('input[type=search]');
    if (search) {
      var timer;
      search.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () { form.submit(); }, 600);
      });
    }
  });
});
