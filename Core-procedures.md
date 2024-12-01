Load password:
https://github.com/soda92/SuRunSrc1216/blob/1f8273969367a3e03829efb7564112324f5755e9/LSALogon.cpp#L413-L423

```cpp
HANDLE GetSavedPasswordUserToken(LPTSTR UserName) {
  TCHAR p[PWLEN] = {0};
  LoadPassword(UserName, p, PWLEN);
  if (!p[0])
    return 0;
  HANDLE hUser = LogonAsAdmin(UserName, p);
  zero(p);
  if (hUser)
    g_Tokens.Add(UserName, hUser);
  return hUser;
}
```

Used in: https://github.com/soda92/SuRunSrc1216/blob/1f8273969367a3e03829efb7564112324f5755e9/LSALogon.cpp#L455-L458

```cpp
HANDLE GetTempAdminToken(LPTSTR UserName) {
  HANDLE hUser = g_Tokens.Find(UserName);
  if (hUser)
    return hUser;
 //...
  NET_API_STATUS st = NetUserSetInfo(NULL, u, 1003, (BYTE *)&ui1003, &dwerr);
  if (st == NERR_UserNotFound)
    return RpcStringFree(&p), GetSavedPasswordUserToken(UserName);
  if (st != NERR_Success) {
    DBGTrace4("NetUserSetInfo(%s,%s,%d) returned %s", (LPCTSTR)u, (LPCTSTR)p,
              dwerr, GetErrorNameStatic(st));
```

Used in ServiceMain: https://github.com/soda92/SuRunSrc1216/blob/1f8273969367a3e03829efb7564112324f5755e9/Service.cpp#L928-L945
```cpp
                  hTok = GetProcessUserToken(g_RunData.CliProcessId);
                else
                  hTok = GetTempAdminToken(g_RunData.UserName);
                TOKEN_STATISTICS tstat = {0};
                if (hTok) {
                  DWORD n = 0;
                  CHK_BOOL_FN(GetTokenInformation(hTok, TokenStatistics, &tstat,
                                                  sizeof(tstat), &n));
                  if (g_RunData.Groups & IS_IN_ADMINS)
                    CloseHandle(hTok);
                } else
                  DBGTrace("GetProcessUserToken NOT ok");
                if (!WriteProcessMemory(pi.hProcess,
                                        BASE_ADDR(&g_AdminTStat, pi.hProcess),
                                        &tstat, sizeof(TOKEN_STATISTICS), &N))
                  DBGTrace1("WriteProcessMemory failed %s",
                            GetLastErrorNameStatic());
              }
```

Token was injected to process!

https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation
ref: https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory
