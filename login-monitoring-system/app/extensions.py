"""Extension objects, created here and attached to the app in create_app()."""
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

login_manager = LoginManager()
csrf = CSRFProtect()
# get_remote_address uses request.remote_addr, the address of the TCP
# connection seen by the server. It never trusts client-supplied headers.
limiter = Limiter(key_func=get_remote_address)
