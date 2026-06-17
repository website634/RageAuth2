# [ ] make gui.py show api validation errors in native status bar

import sys
from datetime import datetime
from my_authgate_app.authgate_api import (
    AuthenticationError,
    AuthgateAPI,
    AuthgateApiError,
    AuthorizationError,
    NetworkError,
    TokenAuthStrategy,
    ValidationError,
)
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

HARDWARE_ID = "some-hardware-id"


class PreviewWindow(QMainWindow):
    def __init__(self, file_name, file_content, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Preview: {file_name}")
        self.setMinimumSize(600, 400)

        # Create central widget with text area
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)

        # Add file info label
        info_label = QLabel(f"File: {file_name}")
        info_label.setStyleSheet("font-weight: bold; margin-bottom: 10px;")
        layout.addWidget(info_label)

        # Add text area for content
        text_area = QTextEdit()
        text_area.setPlainText(file_content)
        text_area.setReadOnly(True)
        layout.addWidget(text_area)


class FileWidget(QWidget):
    def __init__(self, file_obj, client, parent=None):
        super().__init__(parent)
        self.file_obj = file_obj
        self.client = client
        self.downloaded_content = None
        self.preview_window = None
        self.setup_ui()

    def setup_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)

        # File info section
        info_layout = QVBoxLayout()

        # File name
        name_label = QLabel(self.file_obj.name)
        name_label.setStyleSheet("font-weight: bold;")
        info_layout.addWidget(name_label)

        # Mime type
        mime_label = QLabel(f"Type: {self.file_obj.mime_type}")
        mime_label.setStyleSheet("color: gray; font-size: 11px;")
        info_layout.addWidget(mime_label)

        layout.addLayout(info_layout, 1)  # Take most of the space

        # Buttons section
        buttons_layout = QVBoxLayout()

        # Download button
        download_text = (
            "Download (in memory)"
            if not self.file_obj.is_encrypted
            else "Download and decrypt (in memory)"
        )
        self.download_button = QPushButton(download_text)
        self.download_button.clicked.connect(self.on_download)
        buttons_layout.addWidget(self.download_button)

        # Preview button (initially hidden)
        self.preview_button = QPushButton("Preview")
        self.preview_button.clicked.connect(self.on_preview)
        self.preview_button.hide()
        buttons_layout.addWidget(self.preview_button)

        layout.addLayout(buttons_layout)

        # Add border styling
        self.setStyleSheet(
            """
            FileWidget {
                border: 1px solid #ddd;
                border-radius: 5px;
                margin: 2px;
                background-color: white;
            }
            FileWidget:hover {
                background-color: #f5f5f5;
            }
        """
        )

    def on_download(self):
        try:
            # Download the file content (decrypt if encrypted)
            self.downloaded_content = self.client.download_file(
                self.file_obj.id, decrypt=self.file_obj.is_encrypted
            )

            # Update button states
            self.download_button.setText("Downloaded ✓")
            self.download_button.setEnabled(False)
            self.preview_button.show()

        except Exception as e:
            QMessageBox.critical(
                self, "Download Failed", f"Failed to download file: {str(e)}"
            )

    def on_preview(self):
        if self.downloaded_content is None:
            QMessageBox.warning(self, "No Content", "Please download the file first.")
            return

        try:
            # Convert bytes to string for preview
            if isinstance(self.downloaded_content, bytes):
                try:
                    content_str = self.downloaded_content.decode("utf-8")
                except UnicodeDecodeError:
                    content_str = f"[Binary file - {len(self.downloaded_content)} bytes]\n\nThis file contains binary data that cannot be displayed as text."
            else:
                content_str = str(self.downloaded_content)

            # Close existing preview window if open
            if self.preview_window:
                self.preview_window.close()

            # Create and show new preview window
            self.preview_window = PreviewWindow(self.file_obj.name, content_str, self)
            self.preview_window.show()

        except Exception as e:
            QMessageBox.critical(
                self, "Preview Failed", f"Failed to preview file: {str(e)}"
            )


class SimplifiedAuthGateWindow(QMainWindow):
    def __init__(self, client: AuthgateAPI):
        super().__init__()
        self.client = client
        self.is_logged_in = False
        self.setup_ui()

    def setup_ui(self):
        self.setWindowTitle("AuthGate Demo")
        self.setMinimumSize(400, 300)

        # Create central widget and layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # Status label
        self.status_label = QLabel("Not logged in")
        self.status_label.setStyleSheet("font-weight: bold; margin-bottom: 10px;")
        main_layout.addWidget(self.status_label)

        # Username field
        main_layout.addWidget(QLabel("Username:"))
        self.username_edit = QLineEdit()
        main_layout.addWidget(self.username_edit)

        # Password field
        main_layout.addWidget(QLabel("Password:"))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.Password)
        main_layout.addWidget(self.password_edit)

        # Login and Signup buttons
        buttons_layout = QHBoxLayout()

        self.login_button = QPushButton("Log In")
        self.login_button.clicked.connect(self.on_login_logout)
        buttons_layout.addWidget(self.login_button)

        self.signup_button = QPushButton("Sign Up")
        self.signup_button.clicked.connect(self.on_signup)
        buttons_layout.addWidget(self.signup_button)

        main_layout.addLayout(buttons_layout)

        # Horizontal line
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        line.setFrameShadow(QFrame.Sunken)
        main_layout.addWidget(line)

        # License code field
        main_layout.addWidget(QLabel("License Code:"))
        self.license_code_edit = QLineEdit()
        main_layout.addWidget(self.license_code_edit)

        # License code buttons
        license_buttons_layout = QHBoxLayout()

        self.login_license_button = QPushButton("Log In with License")
        self.login_license_button.clicked.connect(self.on_login_with_license)
        license_buttons_layout.addWidget(self.login_license_button)

        self.signup_license_button = QPushButton("Sign Up with License Code")
        self.signup_license_button.clicked.connect(self.on_signup_with_license_code)
        license_buttons_layout.addWidget(self.signup_license_button)

        self.activate_license_button = QPushButton("Activate License")
        self.activate_license_button.clicked.connect(self.on_activate_license)
        license_buttons_layout.addWidget(self.activate_license_button)

        main_layout.addLayout(license_buttons_layout)

        # Horizontal line
        line2 = QFrame()
        line2.setFrameShape(QFrame.HLine)
        line2.setFrameShadow(QFrame.Sunken)
        main_layout.addWidget(line2)

        # Variables section
        main_layout.addWidget(QLabel("Available Variables:"))
        self.variables_list = QListWidget()
        self.variables_list.setMaximumHeight(100)
        main_layout.addWidget(self.variables_list)

        # Files section
        main_layout.addWidget(QLabel("Available Files:"))

        # Create scroll area for files
        self.files_scroll = QScrollArea()
        self.files_scroll.setMaximumHeight(200)
        self.files_scroll.setWidgetResizable(True)

        # Create container widget for file items
        self.files_container = QWidget()
        self.files_layout = QVBoxLayout(self.files_container)
        self.files_layout.setContentsMargins(0, 0, 0, 0)
        self.files_layout.addStretch()  # Add stretch to push items to top

        self.files_scroll.setWidget(self.files_container)
        main_layout.addWidget(self.files_scroll)

        # Timer for temporary status messages
        self.status_timer = QTimer()
        self.status_timer.setSingleShot(True)
        self.status_timer.timeout.connect(self.reset_status)

        # Store original status message
        self.original_status = "Not logged in"

        # Load initial app context data (public variables/files)
        self.refresh_app_context()

    def refresh_app_context(self):
        """Refresh app context data to update variables and files lists"""
        try:
            app_context = self.client.get_app_context()
            self.update_app_context_ui(app_context)
            return app_context

        except Exception as e:
            # Clear lists and optionally show error
            self.variables_list.clear()
            self.clear_file_widgets()
            self.set_temporary_status(
                f"Failed to load app context data: {str(e)}", 3000
            )
            raise e

    def on_login_logout(self):
        if not self.is_logged_in:
            self.handle_login()
        else:
            self.handle_logout()

    def handle_login(self):
        username = self.username_edit.text()
        password = self.password_edit.text()

        if not username or not password:
            QMessageBox.warning(self, "Warning", "Please enter username and password")
            return

        try:
            self.client.login(
                TokenAuthStrategy(
                    username=username, password=password, hardware_id=HARDWARE_ID
                )
            )

            # Refresh app context data
            app_context = self.refresh_app_context()

            # Check user membership status
            if app_context and app_context.user:
                user = app_context.user
                is_active = user.membership.is_active
                status = "active" if is_active else "inactive"
                if user.membership.is_lifetime:
                    status += " (lifetime)"
                else:
                    remaining = user.membership.remaining_time(app_context.server_time)
                    if remaining is not None:
                        status += f" ({remaining} remaining)"

                self.original_status = f"Logged in as {username}. Membership: {status}"
                self.status_label.setText(self.original_status)

                # Update login status and button states
                self.is_logged_in = True
                self.login_button.setText("Log Out")
                self.signup_button.setEnabled(False)
                self.login_license_button.setEnabled(False)
                self.signup_license_button.setEnabled(False)

                # Set LAST_SUCCESSFUL_LOGIN_AT variable
                self.client.set_user_variable(
                    "LAST_SUCCESSFUL_LOGIN_AT", datetime.now().isoformat()
                )
            else:
                self.set_temporary_status(
                    "Login failed: No user information received", 3000
                )

        except ValidationError as e:
            QMessageBox.critical(self, "Validation Error", str(e))
        except AuthenticationError as e:
            QMessageBox.critical(self, "Login Failed", str(e))
        except AuthorizationError as e:
            error_code = e.get_error_code()
            if error_code == "BANNED":
                QMessageBox.critical(self, "Banned", str(e))
            elif error_code == "INACTIVE_MEMBERSHIP":
                QMessageBox.critical(self, "Inactive Membership", str(e))
            else:
                QMessageBox.critical(self, "Authorization Error", str(e))
        except NetworkError as e:
            QMessageBox.critical(self, "Network Error", str(e))
        except AuthgateApiError as e:
            QMessageBox.critical(self, "Login Failed", str(e))
        except Exception as e:
            QMessageBox.critical(self, "Login Failed", str(e))

    def on_login_with_license(self):
        license_code = self.license_code_edit.text()

        if not license_code:
            QMessageBox.warning(self, "Warning", "Please enter a license code")
            return

        try:
            self.client.login(
                TokenAuthStrategy(license_code=license_code, hardware_id=HARDWARE_ID)
            )

            # Refresh app context data
            app_context = self.refresh_app_context()

            # Check user membership status
            if app_context and app_context.user:
                user = app_context.user
                is_active = user.membership.is_active
                status = "active" if is_active else "inactive"
                if user.membership.is_lifetime:
                    status += " (lifetime)"
                else:
                    remaining = user.membership.remaining_time(app_context.server_time)
                    if remaining is not None:
                        status += f" ({remaining} remaining)"

                self.original_status = (
                    f"Logged in with license as {user.username}. Membership: {status}"
                )
                self.status_label.setText(self.original_status)

                # Update login status and button states
                self.is_logged_in = True
                self.login_button.setText("Log Out")
                self.signup_button.setEnabled(False)
                self.login_license_button.setEnabled(False)
                self.signup_license_button.setEnabled(False)
            else:
                self.set_temporary_status(
                    "License login failed: No user information received", 3000
                )

        except ValidationError as e:
            QMessageBox.critical(self, "Validation Error", str(e))
        except AuthorizationError as e:
            error_code = e.get_error_code()
            if error_code == "BANNED":
                QMessageBox.critical(self, "Banned", str(e))
            elif error_code == "INACTIVE_MEMBERSHIP":
                QMessageBox.critical(self, "Inactive Membership", str(e))
            else:
                QMessageBox.critical(self, "Authorization Error", str(e))
        except NetworkError as e:
            QMessageBox.critical(self, "Network Error", str(e))
        except AuthgateApiError as e:
            QMessageBox.critical(self, "License Login Failed", str(e))
        except Exception as e:
            QMessageBox.critical(self, "License Login Failed", str(e))

    def on_signup_with_license_code(self):
        license_code = self.license_code_edit.text()

        if not license_code:
            QMessageBox.warning(self, "Warning", "Please enter a license code")
            return

        try:
            user = self.client.sign_up_with_license_code(
                license_code, hardware_id=HARDWARE_ID
            )
            self.set_temporary_status(
                f"Successfully signed up as {user.username} with license code", 3000
            )

        except ValidationError as e:
            QMessageBox.critical(self, "Validation Error", str(e))
        except AuthenticationError as e:
            QMessageBox.critical(self, "Sign Up Failed", str(e))
        except AuthorizationError as e:
            error_code = e.get_error_code()
            if error_code == "BANNED":
                QMessageBox.critical(self, "Banned", str(e))
            else:
                QMessageBox.critical(self, "Authorization Error", str(e))
        except NetworkError as e:
            QMessageBox.critical(self, "Network Error", str(e))
        except AuthgateApiError as e:
            QMessageBox.critical(self, "Sign Up Failed", str(e))
        except Exception as e:
            QMessageBox.critical(self, "Sign Up Failed", str(e))

    def handle_logout(self):
        self.client.logout()

        # Reset login status and UI
        self.is_logged_in = False
        self.login_button.setText("Log In")
        self.signup_button.setEnabled(True)
        self.login_license_button.setEnabled(True)
        self.signup_license_button.setEnabled(True)

        self.original_status = "Not logged in"
        self.status_label.setText(self.original_status)

        # Refresh app context data to show only public variables/files
        self.refresh_app_context()

    def on_signup(self):
        username = self.username_edit.text()
        password = self.password_edit.text()

        if not username or not password:
            QMessageBox.warning(self, "Warning", "Please enter username and password")
            return

        try:
            self.client.sign_up(username, password, hardware_id=HARDWARE_ID)
            self.set_temporary_status("Signed up", 3000)

        except ValidationError as e:
            QMessageBox.critical(self, "Validation Error", str(e))
        except AuthenticationError as e:
            QMessageBox.critical(self, "Sign Up Failed", str(e))
        except AuthorizationError as e:
            error_code = e.get_error_code()
            if error_code == "BANNED":
                QMessageBox.critical(self, "Banned", str(e))
            else:
                QMessageBox.critical(self, "Authorization Error", str(e))
        except NetworkError as e:
            QMessageBox.critical(self, "Network Error", str(e))
        except AuthgateApiError as e:
            QMessageBox.critical(self, "Signup Failed", str(e))
        except Exception as e:
            QMessageBox.critical(self, "Signup Failed", str(e))

    def on_activate_license(self):
        username = self.username_edit.text()
        password = self.password_edit.text()
        license_code = self.license_code_edit.text()

        if not username or not password:
            QMessageBox.warning(self, "Warning", "Please enter username and password")
            return

        if not license_code:
            QMessageBox.warning(self, "Warning", "Please enter a license code")
            return

        try:
            self.client.activate_license(license_code, username, password)
            self.set_temporary_status("License activated", 3000)

        except ValidationError as e:
            QMessageBox.critical(self, "Validation Error", str(e))
        except AuthenticationError as e:
            QMessageBox.critical(self, "License Activation Failed", str(e))
        except AuthorizationError as e:
            error_code = e.get_error_code()
            if error_code == "BANNED":
                QMessageBox.critical(self, "Banned", str(e))
            else:
                QMessageBox.critical(self, "Authorization Error", str(e))
        except NetworkError as e:
            QMessageBox.critical(self, "Network Error", str(e))
        except AuthgateApiError as e:
            QMessageBox.critical(self, "License Activation Failed", str(e))
        except Exception as e:
            QMessageBox.critical(self, "License Activation Failed", str(e))

    def set_temporary_status(self, message, duration_ms):
        """Set a temporary status message that reverts after the specified duration"""
        self.status_label.setText(message)
        self.status_timer.start(duration_ms)

    def reset_status(self):
        """Reset the status label to its original message"""
        self.status_label.setText(self.original_status)

    def clear_file_widgets(self):
        """Clear all existing file widgets from the layout"""
        while self.files_layout.count() > 1:  # Keep the stretch item
            child = self.files_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

    def update_app_context_ui(self, app_context):
        """Update variables and files lists from a app context object"""
        try:
            # Update variables list
            self.variables_list.clear()
            for variable in app_context.application.variables:
                self.variables_list.addItem(f"{variable.name}: {variable.value}")

            # Clear existing file widgets
            self.clear_file_widgets()

            # Create new file widgets
            for file in app_context.application.files:
                file_widget = FileWidget(file, self.client, self)
                self.files_layout.insertWidget(
                    self.files_layout.count() - 1, file_widget
                )  # Insert before stretch

        except Exception as e:
            self.set_temporary_status(
                f"Failed to update app context data: {str(e)}", 3000
            )


def run_gui():
    # Create application
    app = QApplication(sys.argv)

    # Setup AuthgateAPI client
    client = AuthgateAPI(
        base_url="http://localhost:8000/api/integration",
        api_key="AG6exwh0w6esr2pks37jyz38e1lxpxyu",  # Replace with your actual API key for production
        api_secret="sk_-BXgDwmjhcuMPldWyFRM_TZwZqTJK",  # Replace with your actual API secret for production
        files_encryption_key="BRgk1rdhAmjgBjnghDgnF5x5jmTSjDUMf54dPKJca0Q=",
        request_signing_key="3Kt9lJbN8og+N8vIlIISVYm9kDquwMGyurs+a8ugkrY=",
        request_signing_enabled=True,
        response_signing_key="GaOM6JjG2PY0Mjna4c7dJG4LPzFwly/9JBVhYKzXuJg=",
        response_signing_enabled=True,
    )

    # Create and show main window
    window = SimplifiedAuthGateWindow(client)
    window.show()

    # Run the application
    sys.exit(app.exec())


if __name__ == "__main__":
    run_gui()
