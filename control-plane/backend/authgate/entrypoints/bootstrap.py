from authgate.adapters.background_worker import SyncBackgroundWorker
from authgate.domain import admin, protection
from authgate.service_layer import executor, handlers, interfaces, unit_of_work


def bootstrap(
    uow_factory,
    password_hasher,
    file_storage,
    file_crypto,
    signature_provider,
    nonce_manager,
    background_worker,
):
    injected_command_handlers = {
        protection.commands.CreateApplication: create_event_aware_handler(
            handlers.create_application, uow_factory
        ),
        protection.commands.UpdateApplication: create_event_aware_handler(
            handlers.update_application, uow_factory
        ),
        protection.commands.RegenerateApiSecret: create_event_aware_handler(
            handlers.regenerate_api_secret, uow_factory
        ),
        protection.commands.RegenerateFilesEncryptionKey: create_event_aware_handler(
            handlers.regenerate_files_encryption_key, uow_factory
        ),
        protection.commands.RegenerateRequestSigningKey: create_event_aware_handler(
            handlers.regenerate_request_signing_key, uow_factory
        ),
        protection.commands.RegenerateResponseSigningKey: create_event_aware_handler(
            handlers.regenerate_response_signing_key, uow_factory
        ),
        protection.commands.RegenerateAdminApiKey: create_event_aware_handler(
            handlers.regenerate_admin_api_key, uow_factory
        ),
        protection.commands.RegenerateFileApiCredentials: create_event_aware_handler(
            handlers.regenerate_file_api_credentials, uow_factory
        ),
        protection.commands.CreateLicense: create_event_aware_handler(
            handlers.create_license, uow_factory
        ),
        protection.commands.UpdateLicense: create_event_aware_handler(
            handlers.update_license, uow_factory
        ),
        protection.commands.DeleteLicense: create_event_aware_handler(
            handlers.delete_license, uow_factory
        ),
        protection.commands.BulkDeleteLicenses: create_event_aware_handler(
            handlers.bulk_delete_licenses, uow_factory
        ),
        protection.commands.GenerateLicensesInBulk: create_event_aware_handler(
            handlers.generate_licenses_in_bulk, uow_factory
        ),
        protection.commands.ActivateLicenseAsAdmin: create_event_aware_handler(
            handlers.activate_license_as_admin, uow_factory
        ),
        protection.commands.FreezeLicense: create_event_aware_handler(
            handlers.freeze_license, uow_factory
        ),
        protection.commands.UnfreezeLicense: create_event_aware_handler(
            handlers.unfreeze_license, uow_factory
        ),
        protection.commands.CreateUser: create_event_aware_handler(
            handlers.create_user, uow_factory, password_hasher
        ),
        protection.commands.UpdateUser: create_event_aware_handler(
            handlers.update_user, uow_factory
        ),
        protection.commands.ChangeUserPassword: create_event_aware_handler(
            handlers.change_user_password, uow_factory, password_hasher
        ),
        protection.commands.DeleteUser: create_event_aware_handler(
            handlers.delete_user, uow_factory
        ),
        protection.commands.CreateVariable: create_event_aware_handler(
            handlers.create_variable, uow_factory
        ),
        protection.commands.UpdateVariable: create_event_aware_handler(
            handlers.update_variable, uow_factory
        ),
        protection.commands.DeleteVariable: create_event_aware_handler(
            handlers.delete_variable, uow_factory
        ),
        protection.commands.SignUpWithUsernamePassword: create_event_aware_handler(
            handlers.sign_up, uow_factory, password_hasher
        ),
        protection.commands.ActivateLicenseAsUser: create_event_aware_handler(
            handlers.activate_license_as_user, uow_factory, password_hasher
        ),
        protection.commands.SignUpWithLicenseCode: create_event_aware_handler(
            handlers.sign_up_with_license_code, uow_factory
        ),
        protection.commands.AdminApiAdjustUserMembershipTime: create_event_aware_handler(
            handlers.admin_api_adjust_user_membership_time, uow_factory
        ),
        protection.commands.FreezeApplicationLicenseGate: create_event_aware_handler(
            handlers.freeze_application_license_gate, uow_factory
        ),
        protection.commands.UnfreezeApplicationLicenseGate: create_event_aware_handler(
            handlers.unfreeze_application_license_gate, uow_factory
        ),
        protection.commands.AddTimeToFrozenApplicationLicenses: create_event_aware_handler(
            handlers.add_time_to_frozen_application_licenses, uow_factory
        ),
        protection.commands.BulkAdjustMemberships: create_event_aware_handler(
            handlers.bulk_adjust_memberships, uow_factory
        ),
        protection.commands.BulkDeleteUsers: create_event_aware_handler(
            handlers.bulk_delete_users, uow_factory
        ),
        protection.commands.BulkSetUserVariable: create_event_aware_handler(
            handlers.bulk_set_user_variable, uow_factory
        ),
        protection.commands.BulkDeleteUserVariable: create_event_aware_handler(
            handlers.bulk_delete_user_variable, uow_factory
        ),
        protection.commands.CreateBan: create_event_aware_handler(
            handlers.create_ban, uow_factory
        ),
        protection.commands.BanUser: create_event_aware_handler(
            handlers.ban_user, uow_factory
        ),
        protection.commands.Report: create_event_aware_handler(
            handlers.report, uow_factory
        ),
        protection.commands.Unban: create_event_aware_handler(
            handlers.unban, uow_factory
        ),
        protection.commands.DeleteBan: create_event_aware_handler(
            handlers.delete_ban, uow_factory
        ),
        protection.commands.BulkDeleteBans: create_event_aware_handler(
            handlers.bulk_delete_bans, uow_factory
        ),
        protection.commands.CreateFile: create_event_aware_handler(
            handlers.create_file, uow_factory
        ),
        protection.commands.UpdateFile: create_event_aware_handler(
            handlers.update_file, uow_factory
        ),
        protection.commands.ProcessFile: create_event_aware_handler(
            handlers.process_file, uow_factory, file_storage, file_crypto
        ),
        protection.commands.DeleteFile: create_event_aware_handler(
            handlers.delete_file, uow_factory, file_storage
        ),
        protection.commands.Login: create_event_aware_handler(
            handlers.login, uow_factory, password_hasher
        ),
        protection.commands.Logout: create_event_aware_handler(
            handlers.logout, uow_factory
        ),
        protection.commands.RotateSession: create_event_aware_handler(
            handlers.rotate_session, uow_factory
        ),
        protection.commands.RecordIpAddress: create_event_aware_handler(
            handlers.record_ip_address, uow_factory
        ),
        protection.commands.ResetDevices: create_event_aware_handler(
            handlers.reset_devices, uow_factory, password_hasher
        ),
        protection.commands.IdentifyApplication: create_event_aware_handler(
            handlers.identify_application, uow_factory
        ),
        protection.commands.VerifyRequestSignature: create_event_aware_handler(
            handlers.verify_request_signature,
            uow_factory,
            signature_provider,
            nonce_manager,
        ),
        protection.commands.GenerateResponseSignature: create_event_aware_handler(
            handlers.generate_response_signature, uow_factory, signature_provider
        ),
        protection.commands.AuthenticateApplication: create_event_aware_handler(
            handlers.authenticate_application, uow_factory
        ),
        protection.commands.AuthenticateUser: create_event_aware_handler(
            handlers.authenticate_user, uow_factory
        ),
        protection.commands.CheckAnonymousIpBan: create_event_aware_handler(
            handlers.check_anonymous_ip_ban, uow_factory
        ),
        protection.commands.SetUserVariable: create_event_aware_handler(
            handlers.set_user_variable, uow_factory
        ),
        admin.commands.UpdateAdminSettings: create_event_aware_handler(
            handlers.update_admin_settings, uow_factory
        ),
        admin.commands.OnboardAdmin: create_event_aware_handler(
            handlers.onboard_admin, uow_factory
        ),
    }
    injected_event_handlers = {}
    executor_obj = executor.Executor(
        injected_command_handlers, injected_event_handlers, background_worker
    )
    if isinstance(background_worker, SyncBackgroundWorker):
        background_worker.executor = executor_obj
    return executor_obj


def create_event_aware_handler(handler, uow_factory, *additional_args):
    def wrapper(command):
        uow = uow_factory()
        result = handler(command, uow, *additional_args)
        events = uow.collect_new_events()
        return executor.EventAwareCommandResult(result, events)

    return wrapper
