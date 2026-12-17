
import ssl

import streamlit as st

from modules.authentication import register, login

from modules.database import (
    initialize_database,
    get_all_users,
    get_conversation,
    get_public_keys
)

from modules.hashing_module import generate_hash

from modules.internet_services import (
    CERTIFICATE_DIRECTORY,
    DeliveryRejectedError,
    SecureDeliveryServer,
    deliver_message,
    encode_envelope
)

from modules.key_management import KeyIntegrityError, key_fingerprint

from modules.messaging import (
    prepare_message,
    send_message,
    receive_message,
    InvalidSignatureError,
    MessageIntegrityError,
    MessageAuthenticationError,
    CorruptedMessageDataError
)


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="Secure Communication Suite",
    page_icon="🔐",
    layout="wide"
)

initialize_database()

CERTIFICATE_FILE = CERTIFICATE_DIRECTORY / "cert.pem"
KEY_FILE = CERTIFICATE_DIRECTORY / "key.pem"

MESSAGES_VIEW = "Messages"
DELIVERY_VIEW = "Secure delivery (TLS)"


# ==================================================
# SESSION STATE
# ==================================================

if "user" not in st.session_state:
    st.session_state.user = None

if "selected_user_id" not in st.session_state:
    st.session_state.selected_user_id = None

if "decrypted_messages" not in st.session_state:
    st.session_state.decrypted_messages = {}


# ==================================================
# HELPER FUNCTIONS
# ==================================================

def logout():
    """Clear the authenticated session."""

    st.session_state.user = None
    st.session_state.selected_user_id = None
    st.session_state.decrypted_messages = {}

    st.rerun()


def read_message(user, message):
    """
    Verify and decrypt a message, reusing an earlier successful result.

    The list refreshes every few seconds and each message needs several RSA
    operations. The cache key covers the whole stored row and the sender's
    signing key, so a message is checked again if either one changes.
    """

    cache = st.session_state.decrypted_messages
    sender_keys = get_public_keys(message["sender_id"])
    key = generate_hash(repr((sorted(message.items()), sender_keys)))

    if key not in cache:
        cache[key] = receive_message(user, message["id"])

    return cache[key]


@st.cache_resource
def start_delivery_server():
    """Start one TLS delivery server, shared by all sessions."""

    server = SecureDeliveryServer(CERTIFICATE_FILE, KEY_FILE)
    server.start()

    return server


# ==================================================
# AUTHENTICATION
# ==================================================

def show_authentication():
    """Display login and registration interfaces."""

    st.title("Secure Communication Suite")

    st.caption(
        "A cryptography-based secure messaging application"
    )

    st.divider()

    login_tab, register_tab = st.tabs(
        ["Login", "Register"]
    )

    # ---------------- LOGIN ----------------

    with login_tab:

        st.subheader("Welcome Back")

        with st.form("login_form"):

            username = st.text_input("Username")

            password = st.text_input(
                "Password",
                type="password"
            )

            submitted = st.form_submit_button(
                "Login",
                width="stretch"
            )

            if submitted:

                try:

                    user = login(username, password)

                    if user:

                        st.session_state.user = user
                        st.session_state.selected_user_id = None
                        st.session_state.decrypted_messages = {}

                        st.rerun()

                    else:

                        st.error(
                            "Invalid username or password."
                        )

                except KeyIntegrityError as error:

                    st.error(f"Login blocked. {error}")

                except Exception:

                    st.error(
                        "Login failed. Please try again."
                    )

    # ---------------- REGISTRATION ----------------

    with register_tab:

        st.subheader("Create Account")

        with st.form("register_form"):

            new_username = st.text_input(
                "Choose a username"
            )

            new_password = st.text_input(
                "Choose a password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm password",
                type="password"
            )

            submitted = st.form_submit_button(
                "Create Account",
                width="stretch"
            )

            if submitted:

                if not new_username.strip():

                    st.error(
                        "Username cannot be empty."
                    )

                elif new_password != confirm_password:

                    st.error(
                        "Passwords do not match."
                    )

                else:

                    try:

                        user_id = register(
                            new_username,
                            new_password
                        )

                        st.success(
                            f"Account created successfully! "
                            f"User ID: {user_id}"
                        )

                        st.info(
                            "You can now log in."
                        )

                    except ValueError as error:

                        st.error(str(error))

                    except Exception:

                        st.error(
                            "Registration failed. Please try again."
                        )


# ==================================================
# SIDEBAR
# ==================================================

def show_sidebar(user):
    """Display account information and contacts. Return the chosen view."""

    with st.sidebar:

        st.title("Secure Messages")

        st.success(
            f"Logged in as {user['username']}"
        )

        with st.expander("My keys"):

            st.caption(
                "Two RSA-2048 key pairs, one for encryption and one for "
                "signing. The private keys are stored encrypted with a key "
                "derived from your password."
            )

            st.caption("Your fingerprint (SHA-256)")

            st.code(
                key_fingerprint(
                    user["encryption_public_key"],
                    user["signing_public_key"]
                ),
                language=None,
                wrap_lines=True
            )

        view = st.radio(
            "View",
            [MESSAGES_VIEW, DELIVERY_VIEW]
        )

        st.divider()

        st.subheader("Your Contacts")

        users = get_all_users(
            exclude_user_id=user["id"]
        )

        if not users:

            st.info(
                "No other registered users yet."
            )

        else:

            user_options = {
                item["username"]: item["id"]
                for item in users
            }

            usernames = list(user_options.keys())

            selected_username = st.selectbox(
                "Select a user",
                options=usernames,
                index=None,
                placeholder="Choose a contact...",
                key="contact"
            )

            st.session_state.selected_user_id = (
                user_options.get(selected_username)
            )

        st.divider()

        st.caption("Security protocols")
        st.caption("AES-256-GCM")
        st.caption("RSA-2048 / OAEP")
        st.caption("RSA-PSS / SHA-256")
        st.caption("Argon2id")
        st.caption("TLS 1.3 (delivery service)")

        st.divider()

        if st.button(
            "Logout",
            width="stretch"
        ):

            logout()

    return view


# ==================================================
# CONVERSATION
# ==================================================

def show_contact_fingerprint(contact_id, contact_name):
    """Let the user check that a contact's public keys are genuine."""

    keys = get_public_keys(contact_id)

    if keys is None:
        return

    with st.expander(f"Verify {contact_name}'s keys"):

        st.caption(
            f"Ask {contact_name} in person or by phone to read the "
            "fingerprint under \"My keys\". If it differs from this one, "
            "someone may have replaced the keys."
        )

        st.code(
            key_fingerprint(
                keys["encryption_public_key"],
                keys["signing_public_key"]
            ),
            language=None,
            wrap_lines=True
        )


@st.fragment(run_every=3)
def show_messages(user, contact_id, contact_name):
    """Display the message history, checking for new messages regularly."""

    messages = get_conversation(
        user["id"],
        contact_id
    )

    if not messages:

        st.info(
            "No messages yet. Send your first secure message."
        )

    else:

        for message in messages:

            is_sender = (
                message["sender_id"] == user["id"]
            )

            role = (
                "assistant" if is_sender else "user"
            )

            with st.chat_message(role):

                # Handle corrupted database data individually.
                # Continue to the next message instead of stopping
                # the entire conversation.

                if message.get("_corrupted", False):

                    if is_sender:
                        st.caption("You")
                    else:
                        st.caption(contact_name)

                    st.error(
                        f"Message #{message['id']}: "
                        "Corrupted message data. "
                        "This message contains malformed Base64 "
                        "or invalid cryptographic fields."
                    )

                    continue

                if message["_duplicate"]:

                    st.error(
                        f"Message #{message['id']}: "
                        "Repeated message. This is a copy of an earlier "
                        "message and was not sent again."
                    )

                    continue

                try:

                    # Verify signature and decrypt message
                    decrypted = read_message(user, message)

                    # Display sender information
                    if is_sender:

                        st.caption("You")

                    else:

                        st.caption(
                            decrypted["sender_username"]
                        )

                    # Display decrypted message
                    # st.text, because st.write would interpret Markdown
                    # and load images from addresses chosen by the sender.
                    st.text(
                        decrypted["plaintext"]
                    )

                    # Display successful verification
                    st.caption(
                        f"Signature and SHA-256 hash verified · "
                        f"{decrypted['created_at']} UTC"
                    )

                except MessageIntegrityError:

                    st.error(
                        f"Message #{message['id']}: "
                        "Integrity check failed. The message does not "
                        "match its SHA-256 hash and has been modified."
                    )

                except InvalidSignatureError:

                    st.error(
                        f"Message #{message['id']}: "
                        "Invalid digital signature. "
                        "The message may have been modified "
                        "or its signature is invalid."
                    )

                except MessageAuthenticationError:

                    st.error(
                        f"Message #{message['id']}: "
                        "Authentication failed. "
                        "The encrypted message could not be "
                        "authenticated or decrypted."
                    )

                except CorruptedMessageDataError:

                    st.error(
                        f"Message #{message['id']}: "
                        "Corrupted message data. "
                        "The message contains malformed "
                        "or missing data."
                    )

                except PermissionError:

                    st.error(
                        f"Message #{message['id']}: "
                        "You are not authorized to access this message."
                    )

                except Exception:

                    st.error(
                        f"Message #{message['id']}: "
                        "An unexpected error occurred while "
                        "processing this message."
                    )


def show_conversation(user):
    """Display messages and handle secure communication."""

    receiver_id = st.session_state.selected_user_id

    if receiver_id is None:

        st.title("Secure Communication Suite")

        st.info(
            "Select a contact from the sidebar "
            "to start a conversation."
        )

        return

    users = get_all_users(
        exclude_user_id=user["id"]
    )

    selected_contact = next(
        (
            item
            for item in users
            if item["id"] == receiver_id
        ),
        None
    )

    if selected_contact is None:

        st.warning(
            "This user is no longer available."
        )

        st.session_state.selected_user_id = None

        return

    contact_name = selected_contact["username"]

    st.title(
        f"Conversation with {contact_name}"
    )

    st.caption(
        "Messages are encrypted and digitally signed."
    )

    show_contact_fingerprint(receiver_id, contact_name)

    st.divider()

    # --------------------------------------------------
    # MESSAGE HISTORY
    # --------------------------------------------------

    show_messages(user, receiver_id, contact_name)

    # --------------------------------------------------
    # MESSAGE COMPOSER
    # --------------------------------------------------

    st.divider()

    message_text = st.chat_input(
        f"Write a secure message to {contact_name}..."
    )

    if message_text:

        try:

            send_message(
                user,
                receiver_id,
                message_text
            )

            st.rerun()

        except Exception:

            st.error(
                "Message could not be sent. Please try again."
            )


# ==================================================
# SECURE DELIVERY OVER TLS
# ==================================================

def show_secure_delivery(user):
    """Send a message through the TLS delivery service."""

    st.title("Secure delivery over TLS")

    st.caption(
        "The message is encrypted and signed first, then sent to a delivery "
        "server over TLS 1.3. The server checks the signature and stores the "
        "message without being able to read it."
    )

    if not (CERTIFICATE_FILE.exists() and KEY_FILE.exists()):

        st.warning(
            "No certificate found. Run: "
            "python scripts/generate_certificate.py"
        )

        return

    receiver_id = st.session_state.selected_user_id

    if receiver_id is None:

        st.info("Select a contact from the sidebar first.")

        return

    with st.form("delivery_form", clear_on_submit=True):

        plaintext = st.text_input("Message")

        submitted = st.form_submit_button("Encrypt, sign and deliver")

    if not submitted:
        return

    try:

        envelope = prepare_message(user, receiver_id, plaintext)

        receipt = deliver_message(
            envelope,
            start_delivery_server().port,
            str(CERTIFICATE_FILE)
        )

    except ssl.SSLError:

        st.error(
            "The server could not prove its identity. Nothing was sent."
        )

    except DeliveryRejectedError as error:

        st.error(f"The server refused the message. {error}")

    except ValueError as error:

        st.error(str(error))

    except OSError:

        st.error("The delivery server could not be reached.")

    else:

        st.success(
            f"Delivered as message #{receipt['message_id']}. "
            "It now appears in the conversation."
        )

        st.subheader("Connection")

        st.table({
            "Protocol": receipt["tls_version"],
            "Cipher": receipt["cipher"],
            "Server certificate (SHA-256)":
                receipt["server_certificate_sha256"]
        })

        st.subheader("What the server received")

        st.caption("This data was itself encrypted by TLS on the way.")

        st.json(encode_envelope(envelope).decode("utf-8"))


# ==================================================
# MAIN APPLICATION
# ==================================================

if st.session_state.user is None:

    show_authentication()

else:

    current_user = st.session_state.user

    if show_sidebar(current_user) == DELIVERY_VIEW:

        show_secure_delivery(current_user)

    else:

        show_conversation(current_user)
