export interface paths {
  "/applications/": {
    get: operations["list_applications_applications__get"];
    post: operations["create_application_applications__post"];
  };
  "/applications/{id}": {
    get: operations["get_application_applications__id__get"];
  };
  "/applications/{application_id}": {
    put: operations["update_application_applications__application_id__put"];
  };
  "/applications/{application_id}/regenerate_api_secret": {
    post: operations["regenerate_api_secret_applications__application_id__regenerate_api_secret_post"];
  };
  "/applications/{application_id}/regenerate_files_encryption_key": {
    post: operations["regenerate_files_encryption_key_applications__application_id__regenerate_files_encryption_key_post"];
  };
  "/applications/{application_id}/regenerate_request_signing_key": {
    post: operations["regenerate_request_signing_key_applications__application_id__regenerate_request_signing_key_post"];
  };
  "/applications/{application_id}/regenerate_response_signing_key": {
    post: operations["regenerate_response_signing_key_applications__application_id__regenerate_response_signing_key_post"];
  };
  "/applications/{application_id}/regenerate_admin_api_key": {
    post: operations["regenerate_admin_api_key_applications__application_id__regenerate_admin_api_key_post"];
  };
  "/applications/{application_id}/licenses": {
    get: operations["list_licenses_applications__application_id__licenses_get"];
    post: operations["create_license_applications__application_id__licenses_post"];
  };
  "/applications/{application_id}/licenses/{id}": {
    get: operations["get_license_applications__application_id__licenses__id__get"];
    put: operations["update_license_applications__application_id__licenses__id__put"];
    delete: operations["delete_license_applications__application_id__licenses__id__delete"];
  };
  "/applications/{application_id}/licenses/{id}/activate": {
    post: operations["activate_license_applications__application_id__licenses__id__activate_post"];
  };
  "/applications/{application_id}/licenses/tasks/generate_bulk": {
    post: operations["generate_licenses_in_bulk_applications__application_id__licenses_tasks_generate_bulk_post"];
  };
  "/applications/{application_id}/licenses/tasks/bulk_delete_licenses": {
    post: operations["bulk_delete_licenses_applications__application_id__licenses_tasks_bulk_delete_licenses_post"];
  };
  "/applications/{application_id}/variables": {
    get: operations["list_variables_applications__application_id__variables_get"];
    post: operations["create_variable_applications__application_id__variables_post"];
  };
  "/applications/{application_id}/variables/{name}": {
    get: operations["get_variable_applications__application_id__variables__name__get"];
    put: operations["update_variable_applications__application_id__variables__name__put"];
    delete: operations["delete_variable_applications__application_id__variables__name__delete"];
  };
  "/applications/{application_id}/users": {
    get: operations["list_users_applications__application_id__users_get"];
    post: operations["create_user_applications__application_id__users_post"];
  };
  "/applications/{application_id}/users/{id}": {
    get: operations["get_user_applications__application_id__users__id__get"];
    put: operations["update_user_applications__application_id__users__id__put"];
    delete: operations["delete_user_applications__application_id__users__id__delete"];
  };
  "/applications/{application_id}/users/{id}/ban": {
    post: operations["ban_user_applications__application_id__users__id__ban_post"];
  };
  "/applications/{application_id}/users/{id}/change_password": {
    post: operations["change_user_password_applications__application_id__users__id__change_password_post"];
  };
  "/applications/{application_id}/users/tasks/bulk_adjust_memberships": {
    post: operations["bulk_adjust_memberships_applications__application_id__users_tasks_bulk_adjust_memberships_post"];
  };
  "/applications/{application_id}/users/tasks/bulk_delete_users": {
    post: operations["bulk_delete_users_applications__application_id__users_tasks_bulk_delete_users_post"];
  };
  "/applications/{application_id}/users/tasks/bulk_set_user_variable": {
    post: operations["bulk_set_user_variable_applications__application_id__users_tasks_bulk_set_user_variable_post"];
  };
  "/applications/{application_id}/users/tasks/bulk_delete_user_variable": {
    post: operations["bulk_delete_user_variable_applications__application_id__users_tasks_bulk_delete_user_variable_post"];
  };
  "/applications/{application_id}/files": {
    get: operations["list_files_applications__application_id__files_get"];
    post: operations["create_file_applications__application_id__files_post"];
  };
  "/applications/{application_id}/files/{file_id}": {
    get: operations["get_file_applications__application_id__files__file_id__get"];
    put: operations["update_file_applications__application_id__files__file_id__put"];
    delete: operations["delete_file_applications__application_id__files__file_id__delete"];
  };
  "/applications/{application_id}/files/{file_id}/download": {
    get: operations["download_file_applications__application_id__files__file_id__download_get"];
  };
  "/applications/files/storage-status-options": {
    get: operations["get_storage_status_options_applications_files_storage_status_options_get"];
  };
  "/applications/{application_id}/bans/{id}": {
    get: operations["get_ban_applications__application_id__bans__id__get"];
    delete: operations["delete_ban_applications__application_id__bans__id__delete"];
  };
  "/applications/{application_id}/bans": {
    get: operations["list_bans_applications__application_id__bans_get"];
    post: operations["create_ban_applications__application_id__bans_post"];
  };
  "/applications/{application_id}/bans/{id}/report": {
    post: operations["report_ban_applications__application_id__bans__id__report_post"];
  };
  "/applications/{application_id}/bans/{id}/unban": {
    post: operations["unban_ban_applications__application_id__bans__id__unban_post"];
  };
  "/applications/{application_id}/bans/tasks/bulk_delete_bans": {
    post: operations["bulk_delete_bans_applications__application_id__bans_tasks_bulk_delete_bans_post"];
  };
  "/admin_settings/": {
    get: operations["get_admin_settings_admin_settings__get"];
    put: operations["update_admin_settings_admin_settings__put"];
  };
  "/admin_settings/options": {
    get: operations["get_options_admin_settings_options_get"];
  };
  "/onboarding/": {
    get: operations["get_onboarding_onboarding__get"];
    post: operations["onboard_onboarding__post"];
  };
  "/tasks/": {
    get: operations["get_visible_tasks_tasks__get"];
  };
  "/tasks/{task_id}": {
    get: operations["get_task_tasks__task_id__get"];
  };
  "/tasks/{task_id}/dismiss": {
    post: operations["dismiss_task_endpoint_tasks__task_id__dismiss_post"];
  };
  "/auth/token": {
    post: operations["login_for_access_token_auth_token_post"];
  };
  "/auth/refresh": {
    post: operations["refresh_access_token_auth_refresh_post"];
  };
  "/auth/users/me/": {
    get: operations["read_users_me_auth_users_me__get"];
  };
}
export type webhooks = Record<string, never>;
export interface components {
  schemas: {
    ActivateLicenseRequest: {
      user_id: string;
    };
    AdminSettings: {
      time_zone: "Africa/Abidjan" | "Africa/Accra" | "Africa/Addis_Ababa" | "Africa/Algiers" | "Africa/Asmara" | "Africa/Asmera" | "Africa/Bamako" | "Africa/Bangui" | "Africa/Banjul" | "Africa/Bissau" | "Africa/Blantyre" | "Africa/Brazzaville" | "Africa/Bujumbura" | "Africa/Cairo" | "Africa/Casablanca" | "Africa/Ceuta" | "Africa/Conakry" | "Africa/Dakar" | "Africa/Dar_es_Salaam" | "Africa/Djibouti" | "Africa/Douala" | "Africa/El_Aaiun" | "Africa/Freetown" | "Africa/Gaborone" | "Africa/Harare" | "Africa/Johannesburg" | "Africa/Juba" | "Africa/Kampala" | "Africa/Khartoum" | "Africa/Kigali" | "Africa/Kinshasa" | "Africa/Lagos" | "Africa/Libreville" | "Africa/Lome" | "Africa/Luanda" | "Africa/Lubumbashi" | "Africa/Lusaka" | "Africa/Malabo" | "Africa/Maputo" | "Africa/Maseru" | "Africa/Mbabane" | "Africa/Mogadishu" | "Africa/Monrovia" | "Africa/Nairobi" | "Africa/Ndjamena" | "Africa/Niamey" | "Africa/Nouakchott" | "Africa/Ouagadougou" | "Africa/Porto-Novo" | "Africa/Sao_Tome" | "Africa/Timbuktu" | "Africa/Tripoli" | "Africa/Tunis" | "Africa/Windhoek" | "America/Adak" | "America/Anchorage" | "America/Anguilla" | "America/Antigua" | "America/Araguaina" | "America/Argentina/Buenos_Aires" | "America/Argentina/Catamarca" | "America/Argentina/ComodRivadavia" | "America/Argentina/Cordoba" | "America/Argentina/Jujuy" | "America/Argentina/La_Rioja" | "America/Argentina/Mendoza" | "America/Argentina/Rio_Gallegos" | "America/Argentina/Salta" | "America/Argentina/San_Juan" | "America/Argentina/San_Luis" | "America/Argentina/Tucuman" | "America/Argentina/Ushuaia" | "America/Aruba" | "America/Asuncion" | "America/Atikokan" | "America/Atka" | "America/Bahia" | "America/Bahia_Banderas" | "America/Barbados" | "America/Belem" | "America/Belize" | "America/Blanc-Sablon" | "America/Boa_Vista" | "America/Bogota" | "America/Boise" | "America/Buenos_Aires" | "America/Cambridge_Bay" | "America/Campo_Grande" | "America/Cancun" | "America/Caracas" | "America/Catamarca" | "America/Cayenne" | "America/Cayman" | "America/Chicago" | "America/Chihuahua" | "America/Ciudad_Juarez" | "America/Coral_Harbour" | "America/Cordoba" | "America/Costa_Rica" | "America/Coyhaique" | "America/Creston" | "America/Cuiaba" | "America/Curacao" | "America/Danmarkshavn" | "America/Dawson" | "America/Dawson_Creek" | "America/Denver" | "America/Detroit" | "America/Dominica" | "America/Edmonton" | "America/Eirunepe" | "America/El_Salvador" | "America/Ensenada" | "America/Fort_Nelson" | "America/Fort_Wayne" | "America/Fortaleza" | "America/Glace_Bay" | "America/Godthab" | "America/Goose_Bay" | "America/Grand_Turk" | "America/Grenada" | "America/Guadeloupe" | "America/Guatemala" | "America/Guayaquil" | "America/Guyana" | "America/Halifax" | "America/Havana" | "America/Hermosillo" | "America/Indiana/Indianapolis" | "America/Indiana/Knox" | "America/Indiana/Marengo" | "America/Indiana/Petersburg" | "America/Indiana/Tell_City" | "America/Indiana/Vevay" | "America/Indiana/Vincennes" | "America/Indiana/Winamac" | "America/Indianapolis" | "America/Inuvik" | "America/Iqaluit" | "America/Jamaica" | "America/Jujuy" | "America/Juneau" | "America/Kentucky/Louisville" | "America/Kentucky/Monticello" | "America/Knox_IN" | "America/Kralendijk" | "America/La_Paz" | "America/Lima" | "America/Los_Angeles" | "America/Louisville" | "America/Lower_Princes" | "America/Maceio" | "America/Managua" | "America/Manaus" | "America/Marigot" | "America/Martinique" | "America/Matamoros" | "America/Mazatlan" | "America/Mendoza" | "America/Menominee" | "America/Merida" | "America/Metlakatla" | "America/Mexico_City" | "America/Miquelon" | "America/Moncton" | "America/Monterrey" | "America/Montevideo" | "America/Montreal" | "America/Montserrat" | "America/Nassau" | "America/New_York" | "America/Nipigon" | "America/Nome" | "America/Noronha" | "America/North_Dakota/Beulah" | "America/North_Dakota/Center" | "America/North_Dakota/New_Salem" | "America/Nuuk" | "America/Ojinaga" | "America/Panama" | "America/Pangnirtung" | "America/Paramaribo" | "America/Phoenix" | "America/Port-au-Prince" | "America/Port_of_Spain" | "America/Porto_Acre" | "America/Porto_Velho" | "America/Puerto_Rico" | "America/Punta_Arenas" | "America/Rainy_River" | "America/Rankin_Inlet" | "America/Recife" | "America/Regina" | "America/Resolute" | "America/Rio_Branco" | "America/Rosario" | "America/Santa_Isabel" | "America/Santarem" | "America/Santiago" | "America/Santo_Domingo" | "America/Sao_Paulo" | "America/Scoresbysund" | "America/Shiprock" | "America/Sitka" | "America/St_Barthelemy" | "America/St_Johns" | "America/St_Kitts" | "America/St_Lucia" | "America/St_Thomas" | "America/St_Vincent" | "America/Swift_Current" | "America/Tegucigalpa" | "America/Thule" | "America/Thunder_Bay" | "America/Tijuana" | "America/Toronto" | "America/Tortola" | "America/Vancouver" | "America/Virgin" | "America/Whitehorse" | "America/Winnipeg" | "America/Yakutat" | "America/Yellowknife" | "Antarctica/Casey" | "Antarctica/Davis" | "Antarctica/DumontDUrville" | "Antarctica/Macquarie" | "Antarctica/Mawson" | "Antarctica/McMurdo" | "Antarctica/Palmer" | "Antarctica/Rothera" | "Antarctica/South_Pole" | "Antarctica/Syowa" | "Antarctica/Troll" | "Antarctica/Vostok" | "Arctic/Longyearbyen" | "Asia/Aden" | "Asia/Almaty" | "Asia/Amman" | "Asia/Anadyr" | "Asia/Aqtau" | "Asia/Aqtobe" | "Asia/Ashgabat" | "Asia/Ashkhabad" | "Asia/Atyrau" | "Asia/Baghdad" | "Asia/Bahrain" | "Asia/Baku" | "Asia/Bangkok" | "Asia/Barnaul" | "Asia/Beirut" | "Asia/Bishkek" | "Asia/Brunei" | "Asia/Calcutta" | "Asia/Chita" | "Asia/Choibalsan" | "Asia/Chongqing" | "Asia/Chungking" | "Asia/Colombo" | "Asia/Dacca" | "Asia/Damascus" | "Asia/Dhaka" | "Asia/Dili" | "Asia/Dubai" | "Asia/Dushanbe" | "Asia/Famagusta" | "Asia/Gaza" | "Asia/Harbin" | "Asia/Hebron" | "Asia/Ho_Chi_Minh" | "Asia/Hong_Kong" | "Asia/Hovd" | "Asia/Irkutsk" | "Asia/Istanbul" | "Asia/Jakarta" | "Asia/Jayapura" | "Asia/Jerusalem" | "Asia/Kabul" | "Asia/Kamchatka" | "Asia/Karachi" | "Asia/Kashgar" | "Asia/Kathmandu" | "Asia/Katmandu" | "Asia/Khandyga" | "Asia/Kolkata" | "Asia/Krasnoyarsk" | "Asia/Kuala_Lumpur" | "Asia/Kuching" | "Asia/Kuwait" | "Asia/Macao" | "Asia/Macau" | "Asia/Magadan" | "Asia/Makassar" | "Asia/Manila" | "Asia/Muscat" | "Asia/Nicosia" | "Asia/Novokuznetsk" | "Asia/Novosibirsk" | "Asia/Omsk" | "Asia/Oral" | "Asia/Phnom_Penh" | "Asia/Pontianak" | "Asia/Pyongyang" | "Asia/Qatar" | "Asia/Qostanay" | "Asia/Qyzylorda" | "Asia/Rangoon" | "Asia/Riyadh" | "Asia/Saigon" | "Asia/Sakhalin" | "Asia/Samarkand" | "Asia/Seoul" | "Asia/Shanghai" | "Asia/Singapore" | "Asia/Srednekolymsk" | "Asia/Taipei" | "Asia/Tashkent" | "Asia/Tbilisi" | "Asia/Tehran" | "Asia/Tel_Aviv" | "Asia/Thimbu" | "Asia/Thimphu" | "Asia/Tokyo" | "Asia/Tomsk" | "Asia/Ujung_Pandang" | "Asia/Ulaanbaatar" | "Asia/Ulan_Bator" | "Asia/Urumqi" | "Asia/Ust-Nera" | "Asia/Vientiane" | "Asia/Vladivostok" | "Asia/Yakutsk" | "Asia/Yangon" | "Asia/Yekaterinburg" | "Asia/Yerevan" | "Atlantic/Azores" | "Atlantic/Bermuda" | "Atlantic/Canary" | "Atlantic/Cape_Verde" | "Atlantic/Faeroe" | "Atlantic/Faroe" | "Atlantic/Jan_Mayen" | "Atlantic/Madeira" | "Atlantic/Reykjavik" | "Atlantic/South_Georgia" | "Atlantic/St_Helena" | "Atlantic/Stanley" | "Australia/ACT" | "Australia/Adelaide" | "Australia/Brisbane" | "Australia/Broken_Hill" | "Australia/Canberra" | "Australia/Currie" | "Australia/Darwin" | "Australia/Eucla" | "Australia/Hobart" | "Australia/LHI" | "Australia/Lindeman" | "Australia/Lord_Howe" | "Australia/Melbourne" | "Australia/NSW" | "Australia/North" | "Australia/Perth" | "Australia/Queensland" | "Australia/South" | "Australia/Sydney" | "Australia/Tasmania" | "Australia/Victoria" | "Australia/West" | "Australia/Yancowinna" | "Brazil/Acre" | "Brazil/DeNoronha" | "Brazil/East" | "Brazil/West" | "CET" | "CST6CDT" | "Canada/Atlantic" | "Canada/Central" | "Canada/Eastern" | "Canada/Mountain" | "Canada/Newfoundland" | "Canada/Pacific" | "Canada/Saskatchewan" | "Canada/Yukon" | "Chile/Continental" | "Chile/EasterIsland" | "Cuba" | "EET" | "EST" | "EST5EDT" | "Egypt" | "Eire" | "Etc/GMT" | "Etc/GMT+0" | "Etc/GMT+1" | "Etc/GMT+10" | "Etc/GMT+11" | "Etc/GMT+12" | "Etc/GMT+2" | "Etc/GMT+3" | "Etc/GMT+4" | "Etc/GMT+5" | "Etc/GMT+6" | "Etc/GMT+7" | "Etc/GMT+8" | "Etc/GMT+9" | "Etc/GMT-0" | "Etc/GMT-1" | "Etc/GMT-10" | "Etc/GMT-11" | "Etc/GMT-12" | "Etc/GMT-13" | "Etc/GMT-14" | "Etc/GMT-2" | "Etc/GMT-3" | "Etc/GMT-4" | "Etc/GMT-5" | "Etc/GMT-6" | "Etc/GMT-7" | "Etc/GMT-8" | "Etc/GMT-9" | "Etc/GMT0" | "Etc/Greenwich" | "Etc/UCT" | "Etc/UTC" | "Etc/Universal" | "Etc/Zulu" | "Europe/Amsterdam" | "Europe/Andorra" | "Europe/Astrakhan" | "Europe/Athens" | "Europe/Belfast" | "Europe/Belgrade" | "Europe/Berlin" | "Europe/Bratislava" | "Europe/Brussels" | "Europe/Bucharest" | "Europe/Budapest" | "Europe/Busingen" | "Europe/Chisinau" | "Europe/Copenhagen" | "Europe/Dublin" | "Europe/Gibraltar" | "Europe/Guernsey" | "Europe/Helsinki" | "Europe/Isle_of_Man" | "Europe/Istanbul" | "Europe/Jersey" | "Europe/Kaliningrad" | "Europe/Kiev" | "Europe/Kirov" | "Europe/Kyiv" | "Europe/Lisbon" | "Europe/Ljubljana" | "Europe/London" | "Europe/Luxembourg" | "Europe/Madrid" | "Europe/Malta" | "Europe/Mariehamn" | "Europe/Minsk" | "Europe/Monaco" | "Europe/Moscow" | "Europe/Nicosia" | "Europe/Oslo" | "Europe/Paris" | "Europe/Podgorica" | "Europe/Prague" | "Europe/Riga" | "Europe/Rome" | "Europe/Samara" | "Europe/San_Marino" | "Europe/Sarajevo" | "Europe/Saratov" | "Europe/Simferopol" | "Europe/Skopje" | "Europe/Sofia" | "Europe/Stockholm" | "Europe/Tallinn" | "Europe/Tirane" | "Europe/Tiraspol" | "Europe/Ulyanovsk" | "Europe/Uzhgorod" | "Europe/Vaduz" | "Europe/Vatican" | "Europe/Vienna" | "Europe/Vilnius" | "Europe/Volgograd" | "Europe/Warsaw" | "Europe/Zagreb" | "Europe/Zaporozhye" | "Europe/Zurich" | "Factory" | "GB" | "GB-Eire" | "GMT" | "GMT+0" | "GMT-0" | "GMT0" | "Greenwich" | "HST" | "Hongkong" | "Iceland" | "Indian/Antananarivo" | "Indian/Chagos" | "Indian/Christmas" | "Indian/Cocos" | "Indian/Comoro" | "Indian/Kerguelen" | "Indian/Mahe" | "Indian/Maldives" | "Indian/Mauritius" | "Indian/Mayotte" | "Indian/Reunion" | "Iran" | "Israel" | "Jamaica" | "Japan" | "Kwajalein" | "Libya" | "MET" | "MST" | "MST7MDT" | "Mexico/BajaNorte" | "Mexico/BajaSur" | "Mexico/General" | "NZ" | "NZ-CHAT" | "Navajo" | "PRC" | "PST8PDT" | "Pacific/Apia" | "Pacific/Auckland" | "Pacific/Bougainville" | "Pacific/Chatham" | "Pacific/Chuuk" | "Pacific/Easter" | "Pacific/Efate" | "Pacific/Enderbury" | "Pacific/Fakaofo" | "Pacific/Fiji" | "Pacific/Funafuti" | "Pacific/Galapagos" | "Pacific/Gambier" | "Pacific/Guadalcanal" | "Pacific/Guam" | "Pacific/Honolulu" | "Pacific/Johnston" | "Pacific/Kanton" | "Pacific/Kiritimati" | "Pacific/Kosrae" | "Pacific/Kwajalein" | "Pacific/Majuro" | "Pacific/Marquesas" | "Pacific/Midway" | "Pacific/Nauru" | "Pacific/Niue" | "Pacific/Norfolk" | "Pacific/Noumea" | "Pacific/Pago_Pago" | "Pacific/Palau" | "Pacific/Pitcairn" | "Pacific/Pohnpei" | "Pacific/Ponape" | "Pacific/Port_Moresby" | "Pacific/Rarotonga" | "Pacific/Saipan" | "Pacific/Samoa" | "Pacific/Tahiti" | "Pacific/Tarawa" | "Pacific/Tongatapu" | "Pacific/Truk" | "Pacific/Wake" | "Pacific/Wallis" | "Pacific/Yap" | "Poland" | "Portugal" | "ROC" | "ROK" | "Singapore" | "Turkey" | "UCT" | "US/Alaska" | "US/Aleutian" | "US/Arizona" | "US/Central" | "US/East-Indiana" | "US/Eastern" | "US/Hawaii" | "US/Indiana-Starke" | "US/Michigan" | "US/Mountain" | "US/Pacific" | "US/Samoa" | "UTC" | "Universal" | "W-SU" | "WET" | "Zulu";
      date_format: "MM/DD/YYYY" | "DD/MM/YYYY" | "DD.MM.YYYY" | "DD-MM-YYYY" | "YYYY-MM-DD" | "YYYY/MM/DD" | "YYYY.MM.DD";
      time_format: "1:00pm" | "13:00";
    };
    AdminSettingsOptions: {
      time_zone: ("Africa/Abidjan" | "Africa/Accra" | "Africa/Addis_Ababa" | "Africa/Algiers" | "Africa/Asmara" | "Africa/Asmera" | "Africa/Bamako" | "Africa/Bangui" | "Africa/Banjul" | "Africa/Bissau" | "Africa/Blantyre" | "Africa/Brazzaville" | "Africa/Bujumbura" | "Africa/Cairo" | "Africa/Casablanca" | "Africa/Ceuta" | "Africa/Conakry" | "Africa/Dakar" | "Africa/Dar_es_Salaam" | "Africa/Djibouti" | "Africa/Douala" | "Africa/El_Aaiun" | "Africa/Freetown" | "Africa/Gaborone" | "Africa/Harare" | "Africa/Johannesburg" | "Africa/Juba" | "Africa/Kampala" | "Africa/Khartoum" | "Africa/Kigali" | "Africa/Kinshasa" | "Africa/Lagos" | "Africa/Libreville" | "Africa/Lome" | "Africa/Luanda" | "Africa/Lubumbashi" | "Africa/Lusaka" | "Africa/Malabo" | "Africa/Maputo" | "Africa/Maseru" | "Africa/Mbabane" | "Africa/Mogadishu" | "Africa/Monrovia" | "Africa/Nairobi" | "Africa/Ndjamena" | "Africa/Niamey" | "Africa/Nouakchott" | "Africa/Ouagadougou" | "Africa/Porto-Novo" | "Africa/Sao_Tome" | "Africa/Timbuktu" | "Africa/Tripoli" | "Africa/Tunis" | "Africa/Windhoek" | "America/Adak" | "America/Anchorage" | "America/Anguilla" | "America/Antigua" | "America/Araguaina" | "America/Argentina/Buenos_Aires" | "America/Argentina/Catamarca" | "America/Argentina/ComodRivadavia" | "America/Argentina/Cordoba" | "America/Argentina/Jujuy" | "America/Argentina/La_Rioja" | "America/Argentina/Mendoza" | "America/Argentina/Rio_Gallegos" | "America/Argentina/Salta" | "America/Argentina/San_Juan" | "America/Argentina/San_Luis" | "America/Argentina/Tucuman" | "America/Argentina/Ushuaia" | "America/Aruba" | "America/Asuncion" | "America/Atikokan" | "America/Atka" | "America/Bahia" | "America/Bahia_Banderas" | "America/Barbados" | "America/Belem" | "America/Belize" | "America/Blanc-Sablon" | "America/Boa_Vista" | "America/Bogota" | "America/Boise" | "America/Buenos_Aires" | "America/Cambridge_Bay" | "America/Campo_Grande" | "America/Cancun" | "America/Caracas" | "America/Catamarca" | "America/Cayenne" | "America/Cayman" | "America/Chicago" | "America/Chihuahua" | "America/Ciudad_Juarez" | "America/Coral_Harbour" | "America/Cordoba" | "America/Costa_Rica" | "America/Coyhaique" | "America/Creston" | "America/Cuiaba" | "America/Curacao" | "America/Danmarkshavn" | "America/Dawson" | "America/Dawson_Creek" | "America/Denver" | "America/Detroit" | "America/Dominica" | "America/Edmonton" | "America/Eirunepe" | "America/El_Salvador" | "America/Ensenada" | "America/Fort_Nelson" | "America/Fort_Wayne" | "America/Fortaleza" | "America/Glace_Bay" | "America/Godthab" | "America/Goose_Bay" | "America/Grand_Turk" | "America/Grenada" | "America/Guadeloupe" | "America/Guatemala" | "America/Guayaquil" | "America/Guyana" | "America/Halifax" | "America/Havana" | "America/Hermosillo" | "America/Indiana/Indianapolis" | "America/Indiana/Knox" | "America/Indiana/Marengo" | "America/Indiana/Petersburg" | "America/Indiana/Tell_City" | "America/Indiana/Vevay" | "America/Indiana/Vincennes" | "America/Indiana/Winamac" | "America/Indianapolis" | "America/Inuvik" | "America/Iqaluit" | "America/Jamaica" | "America/Jujuy" | "America/Juneau" | "America/Kentucky/Louisville" | "America/Kentucky/Monticello" | "America/Knox_IN" | "America/Kralendijk" | "America/La_Paz" | "America/Lima" | "America/Los_Angeles" | "America/Louisville" | "America/Lower_Princes" | "America/Maceio" | "America/Managua" | "America/Manaus" | "America/Marigot" | "America/Martinique" | "America/Matamoros" | "America/Mazatlan" | "America/Mendoza" | "America/Menominee" | "America/Merida" | "America/Metlakatla" | "America/Mexico_City" | "America/Miquelon" | "America/Moncton" | "America/Monterrey" | "America/Montevideo" | "America/Montreal" | "America/Montserrat" | "America/Nassau" | "America/New_York" | "America/Nipigon" | "America/Nome" | "America/Noronha" | "America/North_Dakota/Beulah" | "America/North_Dakota/Center" | "America/North_Dakota/New_Salem" | "America/Nuuk" | "America/Ojinaga" | "America/Panama" | "America/Pangnirtung" | "America/Paramaribo" | "America/Phoenix" | "America/Port-au-Prince" | "America/Port_of_Spain" | "America/Porto_Acre" | "America/Porto_Velho" | "America/Puerto_Rico" | "America/Punta_Arenas" | "America/Rainy_River" | "America/Rankin_Inlet" | "America/Recife" | "America/Regina" | "America/Resolute" | "America/Rio_Branco" | "America/Rosario" | "America/Santa_Isabel" | "America/Santarem" | "America/Santiago" | "America/Santo_Domingo" | "America/Sao_Paulo" | "America/Scoresbysund" | "America/Shiprock" | "America/Sitka" | "America/St_Barthelemy" | "America/St_Johns" | "America/St_Kitts" | "America/St_Lucia" | "America/St_Thomas" | "America/St_Vincent" | "America/Swift_Current" | "America/Tegucigalpa" | "America/Thule" | "America/Thunder_Bay" | "America/Tijuana" | "America/Toronto" | "America/Tortola" | "America/Vancouver" | "America/Virgin" | "America/Whitehorse" | "America/Winnipeg" | "America/Yakutat" | "America/Yellowknife" | "Antarctica/Casey" | "Antarctica/Davis" | "Antarctica/DumontDUrville" | "Antarctica/Macquarie" | "Antarctica/Mawson" | "Antarctica/McMurdo" | "Antarctica/Palmer" | "Antarctica/Rothera" | "Antarctica/South_Pole" | "Antarctica/Syowa" | "Antarctica/Troll" | "Antarctica/Vostok" | "Arctic/Longyearbyen" | "Asia/Aden" | "Asia/Almaty" | "Asia/Amman" | "Asia/Anadyr" | "Asia/Aqtau" | "Asia/Aqtobe" | "Asia/Ashgabat" | "Asia/Ashkhabad" | "Asia/Atyrau" | "Asia/Baghdad" | "Asia/Bahrain" | "Asia/Baku" | "Asia/Bangkok" | "Asia/Barnaul" | "Asia/Beirut" | "Asia/Bishkek" | "Asia/Brunei" | "Asia/Calcutta" | "Asia/Chita" | "Asia/Choibalsan" | "Asia/Chongqing" | "Asia/Chungking" | "Asia/Colombo" | "Asia/Dacca" | "Asia/Damascus" | "Asia/Dhaka" | "Asia/Dili" | "Asia/Dubai" | "Asia/Dushanbe" | "Asia/Famagusta" | "Asia/Gaza" | "Asia/Harbin" | "Asia/Hebron" | "Asia/Ho_Chi_Minh" | "Asia/Hong_Kong" | "Asia/Hovd" | "Asia/Irkutsk" | "Asia/Istanbul" | "Asia/Jakarta" | "Asia/Jayapura" | "Asia/Jerusalem" | "Asia/Kabul" | "Asia/Kamchatka" | "Asia/Karachi" | "Asia/Kashgar" | "Asia/Kathmandu" | "Asia/Katmandu" | "Asia/Khandyga" | "Asia/Kolkata" | "Asia/Krasnoyarsk" | "Asia/Kuala_Lumpur" | "Asia/Kuching" | "Asia/Kuwait" | "Asia/Macao" | "Asia/Macau" | "Asia/Magadan" | "Asia/Makassar" | "Asia/Manila" | "Asia/Muscat" | "Asia/Nicosia" | "Asia/Novokuznetsk" | "Asia/Novosibirsk" | "Asia/Omsk" | "Asia/Oral" | "Asia/Phnom_Penh" | "Asia/Pontianak" | "Asia/Pyongyang" | "Asia/Qatar" | "Asia/Qostanay" | "Asia/Qyzylorda" | "Asia/Rangoon" | "Asia/Riyadh" | "Asia/Saigon" | "Asia/Sakhalin" | "Asia/Samarkand" | "Asia/Seoul" | "Asia/Shanghai" | "Asia/Singapore" | "Asia/Srednekolymsk" | "Asia/Taipei" | "Asia/Tashkent" | "Asia/Tbilisi" | "Asia/Tehran" | "Asia/Tel_Aviv" | "Asia/Thimbu" | "Asia/Thimphu" | "Asia/Tokyo" | "Asia/Tomsk" | "Asia/Ujung_Pandang" | "Asia/Ulaanbaatar" | "Asia/Ulan_Bator" | "Asia/Urumqi" | "Asia/Ust-Nera" | "Asia/Vientiane" | "Asia/Vladivostok" | "Asia/Yakutsk" | "Asia/Yangon" | "Asia/Yekaterinburg" | "Asia/Yerevan" | "Atlantic/Azores" | "Atlantic/Bermuda" | "Atlantic/Canary" | "Atlantic/Cape_Verde" | "Atlantic/Faeroe" | "Atlantic/Faroe" | "Atlantic/Jan_Mayen" | "Atlantic/Madeira" | "Atlantic/Reykjavik" | "Atlantic/South_Georgia" | "Atlantic/St_Helena" | "Atlantic/Stanley" | "Australia/ACT" | "Australia/Adelaide" | "Australia/Brisbane" | "Australia/Broken_Hill" | "Australia/Canberra" | "Australia/Currie" | "Australia/Darwin" | "Australia/Eucla" | "Australia/Hobart" | "Australia/LHI" | "Australia/Lindeman" | "Australia/Lord_Howe" | "Australia/Melbourne" | "Australia/NSW" | "Australia/North" | "Australia/Perth" | "Australia/Queensland" | "Australia/South" | "Australia/Sydney" | "Australia/Tasmania" | "Australia/Victoria" | "Australia/West" | "Australia/Yancowinna" | "Brazil/Acre" | "Brazil/DeNoronha" | "Brazil/East" | "Brazil/West" | "CET" | "CST6CDT" | "Canada/Atlantic" | "Canada/Central" | "Canada/Eastern" | "Canada/Mountain" | "Canada/Newfoundland" | "Canada/Pacific" | "Canada/Saskatchewan" | "Canada/Yukon" | "Chile/Continental" | "Chile/EasterIsland" | "Cuba" | "EET" | "EST" | "EST5EDT" | "Egypt" | "Eire" | "Etc/GMT" | "Etc/GMT+0" | "Etc/GMT+1" | "Etc/GMT+10" | "Etc/GMT+11" | "Etc/GMT+12" | "Etc/GMT+2" | "Etc/GMT+3" | "Etc/GMT+4" | "Etc/GMT+5" | "Etc/GMT+6" | "Etc/GMT+7" | "Etc/GMT+8" | "Etc/GMT+9" | "Etc/GMT-0" | "Etc/GMT-1" | "Etc/GMT-10" | "Etc/GMT-11" | "Etc/GMT-12" | "Etc/GMT-13" | "Etc/GMT-14" | "Etc/GMT-2" | "Etc/GMT-3" | "Etc/GMT-4" | "Etc/GMT-5" | "Etc/GMT-6" | "Etc/GMT-7" | "Etc/GMT-8" | "Etc/GMT-9" | "Etc/GMT0" | "Etc/Greenwich" | "Etc/UCT" | "Etc/UTC" | "Etc/Universal" | "Etc/Zulu" | "Europe/Amsterdam" | "Europe/Andorra" | "Europe/Astrakhan" | "Europe/Athens" | "Europe/Belfast" | "Europe/Belgrade" | "Europe/Berlin" | "Europe/Bratislava" | "Europe/Brussels" | "Europe/Bucharest" | "Europe/Budapest" | "Europe/Busingen" | "Europe/Chisinau" | "Europe/Copenhagen" | "Europe/Dublin" | "Europe/Gibraltar" | "Europe/Guernsey" | "Europe/Helsinki" | "Europe/Isle_of_Man" | "Europe/Istanbul" | "Europe/Jersey" | "Europe/Kaliningrad" | "Europe/Kiev" | "Europe/Kirov" | "Europe/Kyiv" | "Europe/Lisbon" | "Europe/Ljubljana" | "Europe/London" | "Europe/Luxembourg" | "Europe/Madrid" | "Europe/Malta" | "Europe/Mariehamn" | "Europe/Minsk" | "Europe/Monaco" | "Europe/Moscow" | "Europe/Nicosia" | "Europe/Oslo" | "Europe/Paris" | "Europe/Podgorica" | "Europe/Prague" | "Europe/Riga" | "Europe/Rome" | "Europe/Samara" | "Europe/San_Marino" | "Europe/Sarajevo" | "Europe/Saratov" | "Europe/Simferopol" | "Europe/Skopje" | "Europe/Sofia" | "Europe/Stockholm" | "Europe/Tallinn" | "Europe/Tirane" | "Europe/Tiraspol" | "Europe/Ulyanovsk" | "Europe/Uzhgorod" | "Europe/Vaduz" | "Europe/Vatican" | "Europe/Vienna" | "Europe/Vilnius" | "Europe/Volgograd" | "Europe/Warsaw" | "Europe/Zagreb" | "Europe/Zaporozhye" | "Europe/Zurich" | "Factory" | "GB" | "GB-Eire" | "GMT" | "GMT+0" | "GMT-0" | "GMT0" | "Greenwich" | "HST" | "Hongkong" | "Iceland" | "Indian/Antananarivo" | "Indian/Chagos" | "Indian/Christmas" | "Indian/Cocos" | "Indian/Comoro" | "Indian/Kerguelen" | "Indian/Mahe" | "Indian/Maldives" | "Indian/Mauritius" | "Indian/Mayotte" | "Indian/Reunion" | "Iran" | "Israel" | "Jamaica" | "Japan" | "Kwajalein" | "Libya" | "MET" | "MST" | "MST7MDT" | "Mexico/BajaNorte" | "Mexico/BajaSur" | "Mexico/General" | "NZ" | "NZ-CHAT" | "Navajo" | "PRC" | "PST8PDT" | "Pacific/Apia" | "Pacific/Auckland" | "Pacific/Bougainville" | "Pacific/Chatham" | "Pacific/Chuuk" | "Pacific/Easter" | "Pacific/Efate" | "Pacific/Enderbury" | "Pacific/Fakaofo" | "Pacific/Fiji" | "Pacific/Funafuti" | "Pacific/Galapagos" | "Pacific/Gambier" | "Pacific/Guadalcanal" | "Pacific/Guam" | "Pacific/Honolulu" | "Pacific/Johnston" | "Pacific/Kanton" | "Pacific/Kiritimati" | "Pacific/Kosrae" | "Pacific/Kwajalein" | "Pacific/Majuro" | "Pacific/Marquesas" | "Pacific/Midway" | "Pacific/Nauru" | "Pacific/Niue" | "Pacific/Norfolk" | "Pacific/Noumea" | "Pacific/Pago_Pago" | "Pacific/Palau" | "Pacific/Pitcairn" | "Pacific/Pohnpei" | "Pacific/Ponape" | "Pacific/Port_Moresby" | "Pacific/Rarotonga" | "Pacific/Saipan" | "Pacific/Samoa" | "Pacific/Tahiti" | "Pacific/Tarawa" | "Pacific/Tongatapu" | "Pacific/Truk" | "Pacific/Wake" | "Pacific/Wallis" | "Pacific/Yap" | "Poland" | "Portugal" | "ROC" | "ROK" | "Singapore" | "Turkey" | "UCT" | "US/Alaska" | "US/Aleutian" | "US/Arizona" | "US/Central" | "US/East-Indiana" | "US/Eastern" | "US/Hawaii" | "US/Indiana-Starke" | "US/Michigan" | "US/Mountain" | "US/Pacific" | "US/Samoa" | "UTC" | "Universal" | "W-SU" | "WET" | "Zulu")[];
      date_format: ("MM/DD/YYYY" | "DD/MM/YYYY" | "DD.MM.YYYY" | "DD-MM-YYYY" | "YYYY-MM-DD" | "YYYY/MM/DD" | "YYYY.MM.DD")[];
      time_format: ("1:00pm" | "13:00")[];
    };
    Application: {
      id: string;
      name: string;
      api_key: string;
      api_secret: string;
      admin_api_key: string;
      files_encryption_key: string;
      request_signing_key: string;
      response_signing_key: string;
      settings: components["schemas"]["ApplicationSettings"];
    };
    ApplicationSettings: {
      allow_anonymous_access: boolean;
      enable_token_auth: boolean;
      enable_request_signing: boolean;
      enable_response_signing: boolean;
      enable_legacy_auth: boolean;
      use_device_authentication: boolean;
    };
    ApplicationSettingsUpdate: {
      allow_anonymous_access: boolean;
      enable_token_auth: boolean;
      enable_request_signing: boolean;
      enable_response_signing: boolean;
      enable_legacy_auth: boolean;
      use_device_authentication: boolean;
    };
    AuthUser: {
      username: string;
      admin_scope?: "global" | "application";
      application_ids?: string[];
      can_approve?: boolean;
    };
    Ban: {
      id: string;
      application_id: string;
      type: components["schemas"]["BanType"];
      identifier: string;
      username: string | null;
      license_code: string | null;
      status: components["schemas"]["BanStatus"];
      is_active: boolean;
      decisions: components["schemas"]["BanDecision"][];
    };
    BanDecision: {
      sequence: number;
      ban_id: string;
      application_id: string;
      status: components["schemas"]["BanStatus"];
      reason: string | null;
      decided_by: components["schemas"]["DecidedBy"];
      decided_at: string;
    };
    BanStatus: "banned" | "unbanned";
    BanType: "user" | "ip_address" | "hardware_id" | "license";
    BanUserRequest: {
      reason: string | null;
    };
    Body_create_file_applications__application_id__files_post: {
      file?: string | null;
      direct_url?: string | null;
      name: string;
      is_public: boolean;
      store_encrypted: boolean;
    };
    Body_login_for_access_token_auth_token_post: {
      grant_type?: string | null;
      username: string;
      password: string;
      scope?: string;
      client_id?: string | null;
      client_secret?: string | null;
    };
    Body_update_file_applications__application_id__files__file_id__put: {
      file?: string | null;
      direct_url?: string | null;
      file_id_mode?: components["schemas"]["FileIdMode"];
      name: string;
      is_public: boolean;
      store_encrypted: boolean;
    };
    BulkAdjustMembershipsRequest: {
      user_ids: string[];
      adjustment_delta_minutes: number | null;
      set_lifetime: boolean;
      remove_lifetime: boolean;
      reason: string | null;
    };
    BulkDeleteBansRequest: {
      ban_ids: string[];
    };
    BulkDeleteLicensesRequest: {
      license_ids: string[];
      revoke_granted_time: boolean;
    };
    BulkDeleteUserVariableRequest: {
      user_ids: string[];
      name: string;
    };
    BulkDeleteUsersRequest: {
      user_ids: string[];
    };
    BulkSetUserVariableRequest: {
      user_ids: string[];
      name: string;
      value: string;
    };
    ChangeUserPasswordRequest: {
      new_password: string;
    };
    CompactApplication: {
      id: string;
      name: string;
    };
    CompactBan: {
      id: string;
      application_id: string;
      type: components["schemas"]["BanType"];
      identifier: string;
      username: string | null;
      license_code: string | null;
      status: components["schemas"]["BanStatus"];
      is_active: boolean;
      decision_count: number;
      latest_decision_at: string;
    };
    CompactMembership: {
      is_active: boolean;
      active_until: string | null;
      is_lifetime: boolean;
      adjustment_count: number;
    };
    CompactUser: {
      id: string;
      application_id: string;
      username: string;
      membership: components["schemas"]["CompactMembership"];
      credential_type: "username_password" | "license_code";
      is_banned: boolean;
    };
    CreateApplicationRequest: {
      name: string;
    };
    CreateBanRequest: {
      type: "ip_address" | "hardware_id";
      identifier: string;
      reason: string | null;
    };
    CreateLicenseRequest: {
      code: string;
      is_credentials_license: boolean;
      limited_to_minutes: number | null;
    };
    CreateUserRequest: {
      username: string;
      password: string;
    };
    CreateVariableRequest: {
      name: string;
      value: string;
      is_public: boolean;
    };
    DecidedBy: "admin" | "system";
    Device: {
      id: string;
      hardware_id: string | null;
      gpu_hardware_id?: string | null;
      machine_hwid_reset_pending?: boolean;
      hardware_id_reset_at?: string | null;
      registered_at: string;
    };
    File: {
      id: string;
      application_id: string;
      name: string;
      is_public: boolean;
      processing_status: components["schemas"]["ProcessingStatus"];
      storage_status: components["schemas"]["StorageStatus"];
      mime_type: string;
      size_bytes: number | null;
      storage_path: string | null;
      original_filename: string;
      store_encrypted: boolean;
      source: components["schemas"]["FileSource"];
      created_at: string;
    };
    FileIdMode: "preserve" | "new";
    FileSource: "DASHBOARD" | "ADMIN_API";
    GenerateLicensesInBulkRequest: {
      is_credentials_license: boolean;
      limited_to_minutes: number | null;
      number_of_licenses: number;
      license_type_id?: string | null;
      code_prefix?: string;
      code_pattern?: string;
      code_character_set?:
        | "upper_alnum"
        | "lower_alnum"
        | "mixed_alnum"
        | "letters"
        | "lower_letters"
        | "mixed_letters"
        | "numbers"
        | "hex";
      note?: string | null;
    };
    HTTPExceptionResponse: {
      detail: string;
    };
    HTTPValidationError: {
      detail?: components["schemas"]["ValidationError"][];
    };
    KnownIpAddress: {
      id: string;
      ip_address: string;
      last_seen_at: string;
    };
    LicenseIpAddress: {
      ip_address: string;
      last_seen_at: string;
    };
    License: {
      id: string;
      application_id: string;
      code: string;
      created_at: string;
      is_credentials_license: boolean;
      limited_to_minutes: number | null;
      activated_by_user_id: string | null;
      known_ip_addresses: components["schemas"]["LicenseIpAddress"][];
    };
    Membership: {
      is_active: boolean;
      active_until: string | null;
      is_lifetime: boolean;
      adjustments: (components["schemas"]["MembershipLicenseAdjustment"] | components["schemas"]["MembershipAdminBulkAdjustment"] | components["schemas"]["MembershipLicenseDeletedAdjustment"] | components["schemas"]["MembershipAdminApiAdjustment"])[];
    };
    MembershipAdminApiAdjustment: {
      id: string;
      minutes: number | null;
      grants_lifetime_access: boolean;
      revokes_lifetime_access: boolean;
      occurred_at: string;
      type: "admin_api";
      adjustment_delta_minutes: number;
    };
    MembershipAdminBulkAdjustment: {
      id: string;
      minutes: number | null;
      grants_lifetime_access: boolean;
      revokes_lifetime_access: boolean;
      occurred_at: string;
      type: "bulk";
      adjustment_delta_minutes: number | null;
      set_lifetime: boolean;
      remove_lifetime: boolean;
      reason: string | null;
    };
    MembershipLicenseAdjustment: {
      id: string;
      minutes: number | null;
      grants_lifetime_access: boolean;
      revokes_lifetime_access: boolean;
      occurred_at: string;
      type: "license";
      license_id: string;
    };
    MembershipLicenseDeletedAdjustment: {
      id: string;
      minutes: number | null;
      grants_lifetime_access: boolean;
      revokes_lifetime_access: boolean;
      occurred_at: string;
      type: "license_deleted";
      license_id: string;
      license_limited_to_minutes: number | null;
    };
    Onboarding: {
      is_onboarded: boolean;
    };
    OnboardingRequest: {
      inferred_settings: components["schemas"]["AdminSettings"];
    };
    ProcessingStatus: "PENDING" | "PROCESSING" | "COMPLETED" | "FAILED";
    RefreshRequest: {
      refresh_token: string;
    };
    ReportRequest: {
      reason: string | null;
    };
    StorageStatus: "NOT_STORED" | "STORED_PLAIN" | "STORED_ENCRYPTED";
    Task: {
      id: string;
      type: string;
      status: components["schemas"]["TaskStatus"];
      command_data: {
        [key: string]: unknown;
      };
      created_at: string;
      updated_at: string;
      started_at: string | null;
      finished_at: string | null;
      error: string | null;
      result: {
        [key: string]: unknown;
      } | string[] | [string, string][] | null;
      visible_to_user: boolean;
    };
    TaskStatus: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";
    Token: {
      access_token: string;
      refresh_token: string;
      token_type: string;
    };
    UnbanRequest: {
      reason: string | null;
    };
    UpdateAdminSettingsRequest: {
      time_zone: "Africa/Abidjan" | "Africa/Accra" | "Africa/Addis_Ababa" | "Africa/Algiers" | "Africa/Asmara" | "Africa/Asmera" | "Africa/Bamako" | "Africa/Bangui" | "Africa/Banjul" | "Africa/Bissau" | "Africa/Blantyre" | "Africa/Brazzaville" | "Africa/Bujumbura" | "Africa/Cairo" | "Africa/Casablanca" | "Africa/Ceuta" | "Africa/Conakry" | "Africa/Dakar" | "Africa/Dar_es_Salaam" | "Africa/Djibouti" | "Africa/Douala" | "Africa/El_Aaiun" | "Africa/Freetown" | "Africa/Gaborone" | "Africa/Harare" | "Africa/Johannesburg" | "Africa/Juba" | "Africa/Kampala" | "Africa/Khartoum" | "Africa/Kigali" | "Africa/Kinshasa" | "Africa/Lagos" | "Africa/Libreville" | "Africa/Lome" | "Africa/Luanda" | "Africa/Lubumbashi" | "Africa/Lusaka" | "Africa/Malabo" | "Africa/Maputo" | "Africa/Maseru" | "Africa/Mbabane" | "Africa/Mogadishu" | "Africa/Monrovia" | "Africa/Nairobi" | "Africa/Ndjamena" | "Africa/Niamey" | "Africa/Nouakchott" | "Africa/Ouagadougou" | "Africa/Porto-Novo" | "Africa/Sao_Tome" | "Africa/Timbuktu" | "Africa/Tripoli" | "Africa/Tunis" | "Africa/Windhoek" | "America/Adak" | "America/Anchorage" | "America/Anguilla" | "America/Antigua" | "America/Araguaina" | "America/Argentina/Buenos_Aires" | "America/Argentina/Catamarca" | "America/Argentina/ComodRivadavia" | "America/Argentina/Cordoba" | "America/Argentina/Jujuy" | "America/Argentina/La_Rioja" | "America/Argentina/Mendoza" | "America/Argentina/Rio_Gallegos" | "America/Argentina/Salta" | "America/Argentina/San_Juan" | "America/Argentina/San_Luis" | "America/Argentina/Tucuman" | "America/Argentina/Ushuaia" | "America/Aruba" | "America/Asuncion" | "America/Atikokan" | "America/Atka" | "America/Bahia" | "America/Bahia_Banderas" | "America/Barbados" | "America/Belem" | "America/Belize" | "America/Blanc-Sablon" | "America/Boa_Vista" | "America/Bogota" | "America/Boise" | "America/Buenos_Aires" | "America/Cambridge_Bay" | "America/Campo_Grande" | "America/Cancun" | "America/Caracas" | "America/Catamarca" | "America/Cayenne" | "America/Cayman" | "America/Chicago" | "America/Chihuahua" | "America/Ciudad_Juarez" | "America/Coral_Harbour" | "America/Cordoba" | "America/Costa_Rica" | "America/Coyhaique" | "America/Creston" | "America/Cuiaba" | "America/Curacao" | "America/Danmarkshavn" | "America/Dawson" | "America/Dawson_Creek" | "America/Denver" | "America/Detroit" | "America/Dominica" | "America/Edmonton" | "America/Eirunepe" | "America/El_Salvador" | "America/Ensenada" | "America/Fort_Nelson" | "America/Fort_Wayne" | "America/Fortaleza" | "America/Glace_Bay" | "America/Godthab" | "America/Goose_Bay" | "America/Grand_Turk" | "America/Grenada" | "America/Guadeloupe" | "America/Guatemala" | "America/Guayaquil" | "America/Guyana" | "America/Halifax" | "America/Havana" | "America/Hermosillo" | "America/Indiana/Indianapolis" | "America/Indiana/Knox" | "America/Indiana/Marengo" | "America/Indiana/Petersburg" | "America/Indiana/Tell_City" | "America/Indiana/Vevay" | "America/Indiana/Vincennes" | "America/Indiana/Winamac" | "America/Indianapolis" | "America/Inuvik" | "America/Iqaluit" | "America/Jamaica" | "America/Jujuy" | "America/Juneau" | "America/Kentucky/Louisville" | "America/Kentucky/Monticello" | "America/Knox_IN" | "America/Kralendijk" | "America/La_Paz" | "America/Lima" | "America/Los_Angeles" | "America/Louisville" | "America/Lower_Princes" | "America/Maceio" | "America/Managua" | "America/Manaus" | "America/Marigot" | "America/Martinique" | "America/Matamoros" | "America/Mazatlan" | "America/Mendoza" | "America/Menominee" | "America/Merida" | "America/Metlakatla" | "America/Mexico_City" | "America/Miquelon" | "America/Moncton" | "America/Monterrey" | "America/Montevideo" | "America/Montreal" | "America/Montserrat" | "America/Nassau" | "America/New_York" | "America/Nipigon" | "America/Nome" | "America/Noronha" | "America/North_Dakota/Beulah" | "America/North_Dakota/Center" | "America/North_Dakota/New_Salem" | "America/Nuuk" | "America/Ojinaga" | "America/Panama" | "America/Pangnirtung" | "America/Paramaribo" | "America/Phoenix" | "America/Port-au-Prince" | "America/Port_of_Spain" | "America/Porto_Acre" | "America/Porto_Velho" | "America/Puerto_Rico" | "America/Punta_Arenas" | "America/Rainy_River" | "America/Rankin_Inlet" | "America/Recife" | "America/Regina" | "America/Resolute" | "America/Rio_Branco" | "America/Rosario" | "America/Santa_Isabel" | "America/Santarem" | "America/Santiago" | "America/Santo_Domingo" | "America/Sao_Paulo" | "America/Scoresbysund" | "America/Shiprock" | "America/Sitka" | "America/St_Barthelemy" | "America/St_Johns" | "America/St_Kitts" | "America/St_Lucia" | "America/St_Thomas" | "America/St_Vincent" | "America/Swift_Current" | "America/Tegucigalpa" | "America/Thule" | "America/Thunder_Bay" | "America/Tijuana" | "America/Toronto" | "America/Tortola" | "America/Vancouver" | "America/Virgin" | "America/Whitehorse" | "America/Winnipeg" | "America/Yakutat" | "America/Yellowknife" | "Antarctica/Casey" | "Antarctica/Davis" | "Antarctica/DumontDUrville" | "Antarctica/Macquarie" | "Antarctica/Mawson" | "Antarctica/McMurdo" | "Antarctica/Palmer" | "Antarctica/Rothera" | "Antarctica/South_Pole" | "Antarctica/Syowa" | "Antarctica/Troll" | "Antarctica/Vostok" | "Arctic/Longyearbyen" | "Asia/Aden" | "Asia/Almaty" | "Asia/Amman" | "Asia/Anadyr" | "Asia/Aqtau" | "Asia/Aqtobe" | "Asia/Ashgabat" | "Asia/Ashkhabad" | "Asia/Atyrau" | "Asia/Baghdad" | "Asia/Bahrain" | "Asia/Baku" | "Asia/Bangkok" | "Asia/Barnaul" | "Asia/Beirut" | "Asia/Bishkek" | "Asia/Brunei" | "Asia/Calcutta" | "Asia/Chita" | "Asia/Choibalsan" | "Asia/Chongqing" | "Asia/Chungking" | "Asia/Colombo" | "Asia/Dacca" | "Asia/Damascus" | "Asia/Dhaka" | "Asia/Dili" | "Asia/Dubai" | "Asia/Dushanbe" | "Asia/Famagusta" | "Asia/Gaza" | "Asia/Harbin" | "Asia/Hebron" | "Asia/Ho_Chi_Minh" | "Asia/Hong_Kong" | "Asia/Hovd" | "Asia/Irkutsk" | "Asia/Istanbul" | "Asia/Jakarta" | "Asia/Jayapura" | "Asia/Jerusalem" | "Asia/Kabul" | "Asia/Kamchatka" | "Asia/Karachi" | "Asia/Kashgar" | "Asia/Kathmandu" | "Asia/Katmandu" | "Asia/Khandyga" | "Asia/Kolkata" | "Asia/Krasnoyarsk" | "Asia/Kuala_Lumpur" | "Asia/Kuching" | "Asia/Kuwait" | "Asia/Macao" | "Asia/Macau" | "Asia/Magadan" | "Asia/Makassar" | "Asia/Manila" | "Asia/Muscat" | "Asia/Nicosia" | "Asia/Novokuznetsk" | "Asia/Novosibirsk" | "Asia/Omsk" | "Asia/Oral" | "Asia/Phnom_Penh" | "Asia/Pontianak" | "Asia/Pyongyang" | "Asia/Qatar" | "Asia/Qostanay" | "Asia/Qyzylorda" | "Asia/Rangoon" | "Asia/Riyadh" | "Asia/Saigon" | "Asia/Sakhalin" | "Asia/Samarkand" | "Asia/Seoul" | "Asia/Shanghai" | "Asia/Singapore" | "Asia/Srednekolymsk" | "Asia/Taipei" | "Asia/Tashkent" | "Asia/Tbilisi" | "Asia/Tehran" | "Asia/Tel_Aviv" | "Asia/Thimbu" | "Asia/Thimphu" | "Asia/Tokyo" | "Asia/Tomsk" | "Asia/Ujung_Pandang" | "Asia/Ulaanbaatar" | "Asia/Ulan_Bator" | "Asia/Urumqi" | "Asia/Ust-Nera" | "Asia/Vientiane" | "Asia/Vladivostok" | "Asia/Yakutsk" | "Asia/Yangon" | "Asia/Yekaterinburg" | "Asia/Yerevan" | "Atlantic/Azores" | "Atlantic/Bermuda" | "Atlantic/Canary" | "Atlantic/Cape_Verde" | "Atlantic/Faeroe" | "Atlantic/Faroe" | "Atlantic/Jan_Mayen" | "Atlantic/Madeira" | "Atlantic/Reykjavik" | "Atlantic/South_Georgia" | "Atlantic/St_Helena" | "Atlantic/Stanley" | "Australia/ACT" | "Australia/Adelaide" | "Australia/Brisbane" | "Australia/Broken_Hill" | "Australia/Canberra" | "Australia/Currie" | "Australia/Darwin" | "Australia/Eucla" | "Australia/Hobart" | "Australia/LHI" | "Australia/Lindeman" | "Australia/Lord_Howe" | "Australia/Melbourne" | "Australia/NSW" | "Australia/North" | "Australia/Perth" | "Australia/Queensland" | "Australia/South" | "Australia/Sydney" | "Australia/Tasmania" | "Australia/Victoria" | "Australia/West" | "Australia/Yancowinna" | "Brazil/Acre" | "Brazil/DeNoronha" | "Brazil/East" | "Brazil/West" | "CET" | "CST6CDT" | "Canada/Atlantic" | "Canada/Central" | "Canada/Eastern" | "Canada/Mountain" | "Canada/Newfoundland" | "Canada/Pacific" | "Canada/Saskatchewan" | "Canada/Yukon" | "Chile/Continental" | "Chile/EasterIsland" | "Cuba" | "EET" | "EST" | "EST5EDT" | "Egypt" | "Eire" | "Etc/GMT" | "Etc/GMT+0" | "Etc/GMT+1" | "Etc/GMT+10" | "Etc/GMT+11" | "Etc/GMT+12" | "Etc/GMT+2" | "Etc/GMT+3" | "Etc/GMT+4" | "Etc/GMT+5" | "Etc/GMT+6" | "Etc/GMT+7" | "Etc/GMT+8" | "Etc/GMT+9" | "Etc/GMT-0" | "Etc/GMT-1" | "Etc/GMT-10" | "Etc/GMT-11" | "Etc/GMT-12" | "Etc/GMT-13" | "Etc/GMT-14" | "Etc/GMT-2" | "Etc/GMT-3" | "Etc/GMT-4" | "Etc/GMT-5" | "Etc/GMT-6" | "Etc/GMT-7" | "Etc/GMT-8" | "Etc/GMT-9" | "Etc/GMT0" | "Etc/Greenwich" | "Etc/UCT" | "Etc/UTC" | "Etc/Universal" | "Etc/Zulu" | "Europe/Amsterdam" | "Europe/Andorra" | "Europe/Astrakhan" | "Europe/Athens" | "Europe/Belfast" | "Europe/Belgrade" | "Europe/Berlin" | "Europe/Bratislava" | "Europe/Brussels" | "Europe/Bucharest" | "Europe/Budapest" | "Europe/Busingen" | "Europe/Chisinau" | "Europe/Copenhagen" | "Europe/Dublin" | "Europe/Gibraltar" | "Europe/Guernsey" | "Europe/Helsinki" | "Europe/Isle_of_Man" | "Europe/Istanbul" | "Europe/Jersey" | "Europe/Kaliningrad" | "Europe/Kiev" | "Europe/Kirov" | "Europe/Kyiv" | "Europe/Lisbon" | "Europe/Ljubljana" | "Europe/London" | "Europe/Luxembourg" | "Europe/Madrid" | "Europe/Malta" | "Europe/Mariehamn" | "Europe/Minsk" | "Europe/Monaco" | "Europe/Moscow" | "Europe/Nicosia" | "Europe/Oslo" | "Europe/Paris" | "Europe/Podgorica" | "Europe/Prague" | "Europe/Riga" | "Europe/Rome" | "Europe/Samara" | "Europe/San_Marino" | "Europe/Sarajevo" | "Europe/Saratov" | "Europe/Simferopol" | "Europe/Skopje" | "Europe/Sofia" | "Europe/Stockholm" | "Europe/Tallinn" | "Europe/Tirane" | "Europe/Tiraspol" | "Europe/Ulyanovsk" | "Europe/Uzhgorod" | "Europe/Vaduz" | "Europe/Vatican" | "Europe/Vienna" | "Europe/Vilnius" | "Europe/Volgograd" | "Europe/Warsaw" | "Europe/Zagreb" | "Europe/Zaporozhye" | "Europe/Zurich" | "Factory" | "GB" | "GB-Eire" | "GMT" | "GMT+0" | "GMT-0" | "GMT0" | "Greenwich" | "HST" | "Hongkong" | "Iceland" | "Indian/Antananarivo" | "Indian/Chagos" | "Indian/Christmas" | "Indian/Cocos" | "Indian/Comoro" | "Indian/Kerguelen" | "Indian/Mahe" | "Indian/Maldives" | "Indian/Mauritius" | "Indian/Mayotte" | "Indian/Reunion" | "Iran" | "Israel" | "Jamaica" | "Japan" | "Kwajalein" | "Libya" | "MET" | "MST" | "MST7MDT" | "Mexico/BajaNorte" | "Mexico/BajaSur" | "Mexico/General" | "NZ" | "NZ-CHAT" | "Navajo" | "PRC" | "PST8PDT" | "Pacific/Apia" | "Pacific/Auckland" | "Pacific/Bougainville" | "Pacific/Chatham" | "Pacific/Chuuk" | "Pacific/Easter" | "Pacific/Efate" | "Pacific/Enderbury" | "Pacific/Fakaofo" | "Pacific/Fiji" | "Pacific/Funafuti" | "Pacific/Galapagos" | "Pacific/Gambier" | "Pacific/Guadalcanal" | "Pacific/Guam" | "Pacific/Honolulu" | "Pacific/Johnston" | "Pacific/Kanton" | "Pacific/Kiritimati" | "Pacific/Kosrae" | "Pacific/Kwajalein" | "Pacific/Majuro" | "Pacific/Marquesas" | "Pacific/Midway" | "Pacific/Nauru" | "Pacific/Niue" | "Pacific/Norfolk" | "Pacific/Noumea" | "Pacific/Pago_Pago" | "Pacific/Palau" | "Pacific/Pitcairn" | "Pacific/Pohnpei" | "Pacific/Ponape" | "Pacific/Port_Moresby" | "Pacific/Rarotonga" | "Pacific/Saipan" | "Pacific/Samoa" | "Pacific/Tahiti" | "Pacific/Tarawa" | "Pacific/Tongatapu" | "Pacific/Truk" | "Pacific/Wake" | "Pacific/Wallis" | "Pacific/Yap" | "Poland" | "Portugal" | "ROC" | "ROK" | "Singapore" | "Turkey" | "UCT" | "US/Alaska" | "US/Aleutian" | "US/Arizona" | "US/Central" | "US/East-Indiana" | "US/Eastern" | "US/Hawaii" | "US/Indiana-Starke" | "US/Michigan" | "US/Mountain" | "US/Pacific" | "US/Samoa" | "UTC" | "Universal" | "W-SU" | "WET" | "Zulu";
      date_format: "MM/DD/YYYY" | "DD/MM/YYYY" | "DD.MM.YYYY" | "DD-MM-YYYY" | "YYYY-MM-DD" | "YYYY/MM/DD" | "YYYY.MM.DD";
      time_format: "1:00pm" | "13:00";
    };
    UpdateApplicationRequest: {
      name: string;
      settings: components["schemas"]["ApplicationSettingsUpdate"];
    };
    UpdateLicenseRequest: {
      code: string;
      is_credentials_license: boolean;
      limited_to_minutes: number | null;
    };
    UpdateUserRequest: {
      allowed_number_of_devices: number;
      allowed_number_of_simultaneous_sessions: number;
      devices_to_unregister: string[];
      user_variables_to_delete: string[];
      user_variables_to_upsert?: components["schemas"]["UserVariableUpsert"][];
    };
    UpdateVariableRequest: {
      name: string;
      value: string;
      is_public: boolean;
    };
    User: {
      id: string;
      application_id: string;
      username: string;
      membership: components["schemas"]["Membership"];
      credential_type: "username_password" | "license_code";
      allowed_number_of_devices: number;
      allowed_number_of_simultaneous_sessions: number;
      registered_devices: components["schemas"]["Device"][];
      known_ip_addresses: components["schemas"]["KnownIpAddress"][];
      user_variables: components["schemas"]["UserVariable"][];
      ban_status: components["schemas"]["authgate__entrypoints__fastapi__api__ui_admin__endpoints__user__BanStatus"];
    };
    UserVariable: {
      id: string;
      name: string;
      value: string;
    };
    UserVariableUpsert: {
      id?: string | null;
      name: string;
      value: string;
    };
    ValidationError: {
      loc: (string | number)[];
      msg: string;
      type: string;
    };
    Variable: {
      application_id: string;
      name: string;
      value: string;
      is_public: boolean;
    };
    authgate__entrypoints__fastapi__api__ui_admin__endpoints__user__BanStatus: {
      status: "never_banned" | "banned" | "unbanned";
      decided_at: string | null;
    };
  };
  responses: never;
  parameters: never;
  requestBodies: never;
  headers: never;
  pathItems: never;
}
export type $defs = Record<string, never>;
export type external = Record<string, never>;
export interface operations {
  list_applications_applications__get: {
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["CompactApplication"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
    };
  };
  create_application_applications__post: {
    requestBody: {
      content: {
        "application/json": components["schemas"]["CreateApplicationRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_application_applications__id__get: {
    parameters: {
      path: {
        id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  update_application_applications__application_id__put: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["UpdateApplicationRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  regenerate_api_secret_applications__application_id__regenerate_api_secret_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  regenerate_files_encryption_key_applications__application_id__regenerate_files_encryption_key_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  regenerate_request_signing_key_applications__application_id__regenerate_request_signing_key_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  regenerate_response_signing_key_applications__application_id__regenerate_response_signing_key_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  regenerate_admin_api_key_applications__application_id__regenerate_admin_api_key_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Application"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  list_licenses_applications__application_id__licenses_get: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["License"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  create_license_applications__application_id__licenses_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["CreateLicenseRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["License"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_license_applications__application_id__licenses__id__get: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["License"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  update_license_applications__application_id__licenses__id__put: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["UpdateLicenseRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["License"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  delete_license_applications__application_id__licenses__id__delete: {
    parameters: {
      query: {
        revoke_granted_time: boolean;
      };
      path: {
        id: string;
        application_id: string;
      };
    };
    responses: {
      204: {
        content: never;
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  activate_license_applications__application_id__licenses__id__activate_post: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["ActivateLicenseRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["License"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  generate_licenses_in_bulk_applications__application_id__licenses_tasks_generate_bulk_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["GenerateLicensesInBulkRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_delete_licenses_applications__application_id__licenses_tasks_bulk_delete_licenses_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkDeleteLicensesRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  list_variables_applications__application_id__variables_get: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Variable"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  create_variable_applications__application_id__variables_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["CreateVariableRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Variable"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_variable_applications__application_id__variables__name__get: {
    parameters: {
      path: {
        name: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Variable"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  update_variable_applications__application_id__variables__name__put: {
    parameters: {
      path: {
        application_id: string;
        name: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["UpdateVariableRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Variable"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  delete_variable_applications__application_id__variables__name__delete: {
    parameters: {
      path: {
        name: string;
        application_id: string;
      };
    };
    responses: {
      204: {
        content: never;
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  list_users_applications__application_id__users_get: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["CompactUser"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  create_user_applications__application_id__users_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["CreateUserRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["User"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_user_applications__application_id__users__id__get: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["User"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  update_user_applications__application_id__users__id__put: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["UpdateUserRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["User"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  delete_user_applications__application_id__users__id__delete: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    responses: {
      204: {
        content: never;
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  ban_user_applications__application_id__users__id__ban_post: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BanUserRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": {
            [key: string]: unknown;
          };
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  change_user_password_applications__application_id__users__id__change_password_post: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["ChangeUserPasswordRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["User"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_adjust_memberships_applications__application_id__users_tasks_bulk_adjust_memberships_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkAdjustMembershipsRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_delete_users_applications__application_id__users_tasks_bulk_delete_users_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkDeleteUsersRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_set_user_variable_applications__application_id__users_tasks_bulk_set_user_variable_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkSetUserVariableRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_delete_user_variable_applications__application_id__users_tasks_bulk_delete_user_variable_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkDeleteUserVariableRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  list_files_applications__application_id__files_get: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["File"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  create_file_applications__application_id__files_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "multipart/form-data": components["schemas"]["Body_create_file_applications__application_id__files_post"];
      };
    };
    responses: {
      201: {
        content: {
          "application/json": components["schemas"]["File"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_file_applications__application_id__files__file_id__get: {
    parameters: {
      path: {
        file_id: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["File"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  update_file_applications__application_id__files__file_id__put: {
    parameters: {
      path: {
        application_id: string;
        file_id: string;
      };
    };
    requestBody: {
      content: {
        "multipart/form-data": components["schemas"]["Body_update_file_applications__application_id__files__file_id__put"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["File"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  delete_file_applications__application_id__files__file_id__delete: {
    parameters: {
      path: {
        file_id: string;
        application_id: string;
      };
    };
    responses: {
      204: {
        content: never;
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  download_file_applications__application_id__files__file_id__download_get: {
    parameters: {
      path: {
        file_id: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/octet-stream": unknown;
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_storage_status_options_applications_files_storage_status_options_get: {
    responses: {
      200: {
        content: {
          "application/json": string[];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
    };
  };
  get_ban_applications__application_id__bans__id__get: {
    parameters: {
      path: {
        id: string;
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Ban"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  delete_ban_applications__application_id__bans__id__delete: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    responses: {
      204: {
        content: never;
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  list_bans_applications__application_id__bans_get: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["CompactBan"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  create_ban_applications__application_id__bans_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["CreateBanRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Ban"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  report_ban_applications__application_id__bans__id__report_post: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["ReportRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Ban"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  unban_ban_applications__application_id__bans__id__unban_post: {
    parameters: {
      path: {
        application_id: string;
        id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["UnbanRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Ban"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  bulk_delete_bans_applications__application_id__bans_tasks_bulk_delete_bans_post: {
    parameters: {
      path: {
        application_id: string;
      };
    };
    requestBody: {
      content: {
        "application/json": components["schemas"]["BulkDeleteBansRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_admin_settings_admin_settings__get: {
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["AdminSettings"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
    };
  };
  update_admin_settings_admin_settings__put: {
    requestBody: {
      content: {
        "application/json": components["schemas"]["UpdateAdminSettingsRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["AdminSettings"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_options_admin_settings_options_get: {
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["AdminSettingsOptions"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
    };
  };
  get_onboarding_onboarding__get: {
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Onboarding"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
    };
  };
  onboard_onboarding__post: {
    requestBody: {
      content: {
        "application/json": components["schemas"]["OnboardingRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Onboarding"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_visible_tasks_tasks__get: {
    parameters: {
      query: {
        application_id: string;
        task_types: string[];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"][];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  get_task_tasks__task_id__get: {
    parameters: {
      path: {
        task_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  dismiss_task_endpoint_tasks__task_id__dismiss_post: {
    parameters: {
      path: {
        task_id: string;
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Task"];
        };
      };
      401: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      404: {
        content: {
          "application/json": components["schemas"]["HTTPExceptionResponse"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  login_for_access_token_auth_token_post: {
    requestBody: {
      content: {
        "application/x-www-form-urlencoded": components["schemas"]["Body_login_for_access_token_auth_token_post"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Token"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  refresh_access_token_auth_refresh_post: {
    requestBody: {
      content: {
        "application/json": components["schemas"]["RefreshRequest"];
      };
    };
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["Token"];
        };
      };
      422: {
        content: {
          "application/json": components["schemas"]["HTTPValidationError"];
        };
      };
    };
  };
  read_users_me_auth_users_me__get: {
    responses: {
      200: {
        content: {
          "application/json": components["schemas"]["AuthUser"];
        };
      };
    };
  };
}
