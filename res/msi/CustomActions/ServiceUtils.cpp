// https://learn.microsoft.com/en-us/windows/win32/services/installing-a-service

#include "pch.h"

#include <iostream>
#include <Windows.h>
#include <strsafe.h>
#include <AclAPI.h>

#pragma comment(lib, "Advapi32.lib")

static void GrantInteractiveServiceStartStopW(SC_HANDLE hService)
{
    DWORD cbNeeded = 0;
    QueryServiceObjectSecurity(hService, DACL_SECURITY_INFORMATION, NULL, 0, &cbNeeded);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cbNeeded == 0) {
        WcaLog(LOGMSG_STANDARD, "QueryServiceObjectSecurity size failed (%d)", GetLastError());
        return;
    }

    PSECURITY_DESCRIPTOR pSD = (PSECURITY_DESCRIPTOR)LocalAlloc(LPTR, cbNeeded);
    if (!pSD) {
        return;
    }

    if (!QueryServiceObjectSecurity(hService, DACL_SECURITY_INFORMATION, pSD, cbNeeded, &cbNeeded)) {
        WcaLog(LOGMSG_STANDARD, "QueryServiceObjectSecurity failed (%d)", GetLastError());
        LocalFree(pSD);
        return;
    }

    BOOL bDaclPresent = FALSE;
    BOOL bDaclDefaulted = FALSE;
    PACL pOldDacl = NULL;
    if (!GetSecurityDescriptorDacl(pSD, &bDaclPresent, &pOldDacl, &bDaclDefaulted)) {
        LocalFree(pSD);
        return;
    }

    BYTE sidBuffer[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof(sidBuffer);
    if (!CreateWellKnownSid(WinInteractiveSid, NULL, (PSID)sidBuffer, &cbSid)) {
        LocalFree(pSD);
        return;
    }

    EXPLICIT_ACCESS_W ea = { 0 };
    ea.grfAccessPermissions = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)sidBuffer;

    PACL pNewDacl = NULL;
    DWORD dwRes = SetEntriesInAclW(1, &ea, pOldDacl, &pNewDacl);
    if (dwRes == ERROR_SUCCESS && pNewDacl != NULL) {
        SECURITY_DESCRIPTOR sdNew;
        if (InitializeSecurityDescriptor(&sdNew, SECURITY_DESCRIPTOR_REVISION) &&
            SetSecurityDescriptorDacl(&sdNew, TRUE, pNewDacl, FALSE)) {
            if (!SetServiceObjectSecurity(hService, DACL_SECURITY_INFORMATION, &sdNew)) {
                WcaLog(LOGMSG_STANDARD, "SetServiceObjectSecurity failed (%d)", GetLastError());
            } else {
                WcaLog(LOGMSG_STANDARD, "Granted INTERACTIVE start/stop/status on service");
            }
        }
        LocalFree(pNewDacl);
    } else {
        WcaLog(LOGMSG_STANDARD, "SetEntriesInAclW failed (%d)", dwRes);
    }

    LocalFree(pSD);
}

bool MyCreateServiceW(LPCWSTR serviceName, LPCWSTR displayName, LPCWSTR binaryPath)
{
    SC_HANDLE schSCManager;
    SC_HANDLE schService;

    // Get a handle to the SCM database. 
    schSCManager = OpenSCManagerW(
        NULL,                    // local computer
        NULL,                    // ServicesActive database 
        SC_MANAGER_ALL_ACCESS);  // full access rights 

    if (NULL == schSCManager)
    {
        DWORD err = GetLastError();
        WcaLog(LOGMSG_STANDARD, "OpenSCManager failed (%d)\n", err);
        SetLastError(err);
        return false;
    }

    // Create the service
    schService = CreateServiceW(
        schSCManager,              // SCM database 
        serviceName,               // name of service 
        displayName,               // service name to display 
        SERVICE_ALL_ACCESS,        // desired access 
        SERVICE_WIN32_OWN_PROCESS, // service type 
        SERVICE_AUTO_START,        // start type 
        SERVICE_ERROR_NORMAL,      // error control type 
        binaryPath,                // path to service's binary 
        NULL,                      // no load ordering group 
        NULL,                      // no tag identifier 
        NULL,                      // no dependencies 
        NULL,                      // LocalSystem account 
        NULL);                     // no password 
    if (schService == NULL)
    {
        DWORD err = GetLastError();
        WcaLog(LOGMSG_STANDARD, "CreateService failed (%d)\n", err);
        CloseServiceHandle(schSCManager);
        SetLastError(err);
        return false;
    }
    else
    {
        WcaLog(LOGMSG_STANDARD, "Service installed successfully\n");
        GrantInteractiveServiceStartStopW(schService);
    }

    CloseServiceHandle(schService);
    CloseServiceHandle(schSCManager);
    return true;
}

bool MyDeleteServiceW(LPCWSTR serviceName)
{
    SC_HANDLE hSCManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCManager == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open Service Control Manager, error: 0x%02X", GetLastError());
        return false;
    }

    SC_HANDLE hService = OpenServiceW(hSCManager, serviceName, SERVICE_STOP | DELETE);
    if (hService == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open service: %ls, error: 0x%02X", serviceName, GetLastError());
        CloseServiceHandle(hSCManager);
        return false;
    }

    SERVICE_STATUS serviceStatus;
    if (ControlService(hService, SERVICE_CONTROL_STOP, &serviceStatus)) {
        WcaLog(LOGMSG_STANDARD, "Stopping service: %ls", serviceName);
    }

    bool success = DeleteService(hService);
    if (!success) {
        WcaLog(LOGMSG_STANDARD, "Failed to delete service: %ls, error: 0x%02X", serviceName, GetLastError());
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);

    return success;
}

bool MyStartServiceW(LPCWSTR serviceName)
{
    SC_HANDLE hSCManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCManager == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open Service Control Manager, error: 0x%02X", GetLastError());
        return false;
    }

    SC_HANDLE hService = OpenServiceW(hSCManager, serviceName, SERVICE_START);
    if (hService == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open service: %ls, error: 0x%02X", serviceName, GetLastError());
        CloseServiceHandle(hSCManager);
        return false;
    }

    bool success = StartServiceW(hService, 0, NULL);
    if (!success) {
        WcaLog(LOGMSG_STANDARD, "Failed to start service: %ls, error: 0x%02X", serviceName, GetLastError());
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);

    return success;
}

bool MyStopServiceW(LPCWSTR serviceName)
{
    SC_HANDLE hSCManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCManager == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open Service Control Manager");
        return false;
    }

    SC_HANDLE hService = OpenServiceW(hSCManager, serviceName, SERVICE_STOP);
    if (hService == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open service: %ls", serviceName);
        CloseServiceHandle(hSCManager);
        return false;
    }

    SERVICE_STATUS serviceStatus;
    if (!ControlService(hService, SERVICE_CONTROL_STOP, &serviceStatus)) {
        WcaLog(LOGMSG_STANDARD, "Failed to stop service: %ls", serviceName);
        CloseServiceHandle(hService);
        CloseServiceHandle(hSCManager);
        return false;
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);

    return true;
}

bool QueryServiceStatusExW(LPCWSTR serviceName, SERVICE_STATUS_PROCESS* status)
{
    SC_HANDLE hSCManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCManager == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open Service Control Manager");
        return false;
    }

    SC_HANDLE hService = OpenServiceW(hSCManager, serviceName, SERVICE_QUERY_STATUS);
    if (hService == NULL) {
        WcaLog(LOGMSG_STANDARD, "Failed to open service: %ls", serviceName);
        CloseServiceHandle(hSCManager);
        return false;
    }

    DWORD bytesNeeded;
    BOOL success = QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(status), sizeof(*status), &bytesNeeded);
    if (!success) {
        WcaLog(LOGMSG_STANDARD, "Failed to query service: %ls", serviceName);
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);

    return success;
}

bool IsServiceRunningW(LPCWSTR serviceName)
{
    SERVICE_STATUS_PROCESS serviceStatus;
    QueryServiceStatusExW(serviceName, &serviceStatus);
    return (serviceStatus.dwCurrentState == SERVICE_RUNNING);
}
