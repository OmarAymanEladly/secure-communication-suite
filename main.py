
import streamlit as st

from modules.authentication import register, login

from modules.database import (
    initialize_database,
    get_all_users,
    get_conversation
)

from modules.messaging import (
    send_message,
    receive_message,
    InvalidSignatureError,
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


# ==================================================
# SESSION STATE
# ==================================================

if "user" not in st.session_state:
    st.session_state.user = None

if "selected_user_id" not in st.session_state:
    st.session_state.selected_user_id = None


# ==================================================
# HELPER FUNCTIONS
# ==================================================

def logout():
    """Clear the authenticated session."""

    st.session_state.user = None
    st.session_state.selected_user_id = None

    st.rerun()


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
                use_container_width=True
            )

            if submitted:

                try:

                    user = login(username, password)

                    if user:

                        st.session_state.user = user
                        st.session_state.selected_user_id = None

                        st.rerun()

                    else:

                        st.error(
                            "Invalid username or password."
                        )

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
                use_container_width=True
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
    """Display account information and available contacts."""

    with st.sidebar:

        st.title("Secure Messages")

        st.success(
            f"Logged in as {user['username']}"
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
                placeholder="Choose a contact..."
            )

            if selected_username:

                st.session_state.selected_user_id = (
                    user_options[selected_username]
                )

        st.divider()

        st.caption("Security protocols")
        st.caption("AES-256-GCM")
        st.caption("RSA-2048 / OAEP")
        st.caption("RSA-PSS / SHA-256")
        st.caption("Argon2id")

        st.divider()

        if st.button(
            "Logout",
            use_container_width=True
        ):

            logout()


# ==================================================
# CONVERSATION
# ==================================================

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

    st.divider()

    # --------------------------------------------------
    # MESSAGE HISTORY
    # --------------------------------------------------

    messages = get_conversation(
        user["id"],
        receiver_id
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

                try:

                    # Verify signature and decrypt message
                    decrypted = receive_message(
                        user,
                        message["id"]
                    )

                    # Display sender information
                    if is_sender:

                        st.caption("You")

                    else:

                        st.caption(
                            decrypted["sender_username"]
                        )

                    # Display decrypted message
                    st.write(
                        decrypted["plaintext"]
                    )

                    # Display successful verification
                    st.caption(
                        "Signature verified"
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
# MAIN APPLICATION
# ==================================================

if st.session_state.user is None:

    show_authentication()

else:

    current_user = st.session_state.user

    show_sidebar(current_user)

    show_conversation(current_user)
