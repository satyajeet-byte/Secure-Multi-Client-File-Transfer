import getpass

from server.auth import (register_user, user_exists)


# Interactively prompts for credentials to register a new user account via the console.
def main():
    print("=" * 50)
    print("       CREATE USER ACCOUNT")
    print("=" * 50)

    while True:
        username = input("Username: ").strip()

        if not username:
            print("Username cannot be empty.")
            continue

        if user_exists(username):
            print("Username already exists.")
            continue

        password = getpass.getpass("Password: ")
        confirm_password = getpass.getpass("Confirm password: ")

        if password != confirm_password:
            print("Passwords do not match.")
            continue

        try:
            created = register_user(username, password)

            if created:
                print()
                print("Account created successfully.")
                print(f"Username: {username}")
                print()
                break

            print("Username already exists.")

        except ValueError as exc:
            print(f"Error: {exc}")


if __name__ == "__main__":
    main()