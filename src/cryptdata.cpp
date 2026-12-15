/*
 * Copyright (C) 2014 Red Hat
 *
 * This file is part of openconnect-gui.
 *
 * openconnect-gui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "cryptdata.h"

#if defined(_WIN32)
// FIXME: these 2 files have to be in this order: windows.h, winbsae.h ???
#include <windows.h>
#include <winbase.h>

typedef WINBOOL(WINAPI* CryptProtectDataFunc)(DATA_BLOB* pDataIn,
    LPCWSTR szDataDescr,
    DATA_BLOB* pOptionalEntropy,
    PVOID pvReserved,
    CRYPTPROTECT_PROMPTSTRUCT*
        pPromptStruct,
    DWORD dwFlags,
    DATA_BLOB* pDataOut);
typedef WINBOOL(WINAPI* CryptUnprotectDataFunc)(DATA_BLOB* pDataIn,
    LPWSTR* ppszDataDescr,
    DATA_BLOB* pOptionalEntropy,
    PVOID pvReserved,
    CRYPTPROTECT_PROMPTSTRUCT*
        pPromptStruct,
    DWORD dwFlags,
    DATA_BLOB* pDataOut);

static CryptProtectDataFunc pCryptProtectData;
static CryptUnprotectDataFunc pCryptUnprotectData;
static int lib_init = 0;

/*
 * GetProcAddress() returns a FARPROC.
 * 
 * GCC 8 adds -Wcast-function-type, enabled by default with -Wextra,
 * which emits a warning when casting from FARPROC to more specific
 * function pointers such as CryptProtectDataFunc/CryptUnprotectDataFunc.
 * We need this hack to get rid of the warning.
 */
template<typename TargetType>
static TargetType Cast_GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
    FARPROC p = GetProcAddress(hModule, lpProcName);
    return reinterpret_cast<TargetType>(reinterpret_cast<void *>(p));
}

static void __attribute__((constructor)) init(void)
{
    static HMODULE lib;
    lib = LoadLibraryA("crypt32.dll");
    if (lib == NULL)
        return;

    pCryptProtectData = Cast_GetProcAddress<CryptProtectDataFunc>(lib, "CryptProtectData");
    pCryptUnprotectData = Cast_GetProcAddress<CryptUnprotectDataFunc>(lib, "CryptUnprotectData");
    if (pCryptProtectData == NULL || pCryptUnprotectData == NULL) {
        FreeLibrary(lib);
        return;
    }
    lib_init = 1;
}

bool CryptData::encode(const QString& context, const QString& secret, QByteArray& encoded)
{
    encoded.clear();
    if (secret.isEmpty())
        return true;
    if (!lib_init)
        return false;

    // Preserve the existing DPAPI wire format and its NUL-terminated entropy.
    QByteArray input = secret.toUtf8();
    input.append('\0');
    QByteArray contextBytes = context.toUtf8();
    contextBytes.append('\0');
    DATA_BLOB data{static_cast<DWORD>(input.size()), reinterpret_cast<BYTE*>(input.data())};
    DATA_BLOB entropy{static_cast<DWORD>(contextBytes.size()), reinterpret_cast<BYTE*>(contextBytes.data())};
    DATA_BLOB output{};
    const BOOL ok = pCryptProtectData(&data, nullptr, &entropy, nullptr, nullptr,
                                    CRYPTPROTECT_UI_FORBIDDEN, &output);
    SecureZeroMemory(input.data(), static_cast<SIZE_T>(input.size()));
    if (!ok)
        return false;
    encoded = QByteArrayLiteral("xxxx") + QByteArray::fromRawData(
        reinterpret_cast<const char*>(output.pbData), output.cbData).toBase64();
    LocalFree(output.pbData);
    return true;
}

bool CryptData::decode(const QString& context, const QByteArray& encoded, QString& secret)
{
    secret.clear();
    if (encoded.isEmpty())
        return true;
    if (!lib_init || !encoded.startsWith("xxxx"))
        return false;

    QByteArray input = QByteArray::fromBase64(encoded.mid(4), QByteArray::AbortOnBase64DecodingErrors);
    if (input.isEmpty())
        return false;
    QByteArray contextBytes = context.toUtf8();
    contextBytes.append('\0');
    DATA_BLOB data{static_cast<DWORD>(input.size()), reinterpret_cast<BYTE*>(input.data())};
    DATA_BLOB entropy{static_cast<DWORD>(contextBytes.size()), reinterpret_cast<BYTE*>(contextBytes.data())};
    DATA_BLOB output{};
    if (!pCryptUnprotectData(&data, nullptr, &entropy, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &output))
        return false;

    const bool terminated = output.cbData > 0 && output.pbData[output.cbData - 1] == 0;
    if (terminated)
        secret = QString::fromUtf8(reinterpret_cast<const char*>(output.pbData), output.cbData - 1);
    if (output.cbData > 0)
        SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return terminated;
}

#elif defined(__APPLE__)
// macOS: секреты в связке ключей пользователя (Keychain, Security.framework,
// чистый C без ObjC). В профиле хранится только маркер "keychain" — само
// значение лежит в Keychain под service="NeoRoute VPN <gateway>". Это
// безопаснее DPAPI-поля в реестре и переживает переименование профиля.
// Секреты, перенесённые из Windows-профиля ("xxxx..."), расшифровать нельзя —
// decode вернёт false, и загрузка профиля объяснит причину.

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

namespace
{
CFStringRef cfString(const QString& value)
{
    const QByteArray utf8 = value.toUtf8();
    return CFStringCreateWithBytes(kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(utf8.constData()),
        static_cast<CFIndex>(utf8.size()), kCFStringEncodingUTF8, false);
}
}

bool CryptData::encode(const QString& context, const QString& secret, QByteArray& encoded)
{
    encoded.clear();
    if (secret.isEmpty()) {
        return true;
    }

    const QByteArray payload = secret.toUtf8();
    CFStringRef service = cfString(QStringLiteral("NeoRoute VPN ") + context);
    CFStringRef account = cfString(QStringLiteral("secret"));
    CFDataRef data = CFDataCreate(kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(payload.constData()),
        static_cast<CFIndex>(payload.size()));

    /* Обновляем только запись этого профиля и назначения. Сначала не удалять:
     * если Keychain откажет в записи нового значения, старое должно остаться. */
    const void* selectKeys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void* selectValues[] = { kSecClassGenericPassword, service, account };
    CFDictionaryRef selectQuery = CFDictionaryCreate(kCFAllocatorDefault, selectKeys, selectValues, 3,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    const void* updateKeys[] = { kSecValueData };
    const void* updateValues[] = { data };
    CFDictionaryRef updateQuery = CFDictionaryCreate(kCFAllocatorDefault, updateKeys, updateValues, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    OSStatus status = SecItemUpdate(selectQuery, updateQuery);
    CFRelease(updateQuery);
    if (status == errSecItemNotFound) {
        const void* addKeys[] = { kSecClass, kSecAttrService, kSecAttrAccount,
            kSecValueData, kSecAttrAccessible };
        const void* addValues[] = { kSecClassGenericPassword, service, account, data,
            kSecAttrAccessibleAfterFirstUnlock };
        CFDictionaryRef addQuery = CFDictionaryCreate(kCFAllocatorDefault, addKeys, addValues, 5,
            &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        status = SecItemAdd(addQuery, nullptr);
        CFRelease(addQuery);
    }

    CFRelease(selectQuery);
    CFRelease(data);
    CFRelease(account);
    CFRelease(service);
    if (status != errSecSuccess) {
        return false;
    }
    /* Маркер в профиле: значение теперь живёт в Keychain. */
    /* Новый маркер отличает запись с UUID профиля от старой общей записи
     * "NeoRoute VPN <gateway>". Старый маркер оставляем только для чтения. */
    encoded = QByteArrayLiteral("keychain:v2");
    return true;
}

bool CryptData::decode(const QString& context, const QByteArray& encoded, QString& secret)
{
    secret.clear();
    if (encoded.isEmpty()) {
        return true;
    }
    /* Перенесённый из Windows зашифрованный блоб на macOS не расшифровать. */
    if (!encoded.startsWith("keychain")) {
        return false;
    }

    CFStringRef service = cfString(QStringLiteral("NeoRoute VPN ") + context);
    CFStringRef account = cfString(QStringLiteral("secret"));
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount,
        kSecReturnData, kSecMatchLimit };
    const void* values[] = { kSecClassGenericPassword, service, account,
        kCFBooleanTrue, kSecMatchLimitOne };
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 5,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFTypeRef result = nullptr;
    const OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(account);
    CFRelease(service);
    if (status != errSecSuccess || result == nullptr) {
        return false;
    }
    const CFDataRef data = static_cast<CFDataRef>(result);
    secret = QString::fromUtf8(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
        static_cast<int>(CFDataGetLength(data)));
    CFRelease(result);
    return true;
}

#else

// There is no platform credential store wired up here. Never write plaintext.
bool CryptData::encode(const QString&, const QString& secret, QByteArray& encoded)
{
    encoded.clear();
    return secret.isEmpty();
}

bool CryptData::decode(const QString&, const QByteArray& encoded, QString& secret)
{
    secret.clear();
    return encoded.isEmpty();
}

#endif

QString CryptData::profileContext(const QString& profileId, const QString& gateway,
                                  const QString& purpose)
{
#if defined(__APPLE__)
    Q_UNUSED(gateway);
    return QStringLiteral("v2:") + profileId + QLatin1Char(':') + purpose;
#else
    Q_UNUSED(profileId);
    Q_UNUSED(purpose);
    return gateway;
#endif
}

bool CryptData::decodeProfileSecret(const QString& profileId, const QString& gateway,
                                    const QString& purpose, const QByteArray& encoded,
                                    QString& secret)
{
    /* Старый общий слот 1.0.10 перезаписывался при каждом сохранении. Его
     * маркер не говорит, пароль там, ключ или токен. Не размножаем один
     * неизвестный секрет по трём полям: такое значение требуется ввести
     * заново. Саму старую запись Keychain сохраняем, не удаляем. */
    return decode(profileContext(profileId, gateway, purpose), encoded, secret);
}
