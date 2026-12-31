# Warden — 3 Kulvarlı Mimari, Güvenlik ve Güvenilirlik Denetim Raporu

> **Kapsam ve Yöntem:** Bu denetim tamamen salt okunur yürütülmüştür (kaynak kodda değişiklik yapılmamış; Gradle, npm veya test çalıştırılmamıştır). `src/main/java/com/yigitucun/warden` altındaki **43 üst paket** (`686` Java dosyası + `6` kök sınıf), Flyway `V1`–`V56` migrasyonları, **8 `SecurityFilterChain` bean'i**, `WardenArchitectureTest` / `archunit_store`, `WardenRuntimeHints`, `application.yaml`, `.env.example` ve `compose.yaml` 3 paralel kulvar (Mimari & Modülerlik, Güvenlik & Çoklu Kiracı İzolasyonu, Veri & HA & Native/AOT) halinde incelenmiş; tüm P0 bulguları ve temel P1 bulguları doğrudan kaynak koddan çapraz doğrulanarak tekilleştirilmiştir.
>
> **Tarih:** 2026-12-31

---

## 1. Executive Health Score

- **Mimari & Modülerlik (6.5 / 10):** Warden'ın çoklu kiracı (multi-realm) veri modeli sağlamdır ve [WardenArchitectureTest.java](../src/test/java/com/yigitucun/warden/architecture/WardenArchitectureTest.java) içinde çalışan 6 katı ArchUnit kuralı bulunur. Ancak 43 üst paketten **17'si** hâlâ **2 güçlü bağlı bileşen (SCC)** içinde kilitlidir ([archunit_store/b994d3ab-b9ea-4b21-a33d-7420527c010e](../src/test/resources/archunit_store/b994d3ab-b9ea-4b21-a33d-7420527c010e) içindeki **68 donmuş bytecode kenarının tamamı canlıdır, 0'ı bayattır**; buna `javac` sabit içi yerleştirme nedeniyle ArchUnit'in göremediği 1 kaynak-seviye döngü eklenince toplam **69 canlı döngü kenarı** vardır). `admin.web`, `api.web`, `scim` ve `userimport` arasında yaşam döngüsü orkestrasyonunun çoğaltılması canlı güvenlik sapmasına yol açmıştır (bkz. P0-3 ve P1-9). Ayrıca **80 dosya 450 satırı**, **18 Spring bileşeni 10 enjekte bağımlılığı** aşmaktadır; `maintenance` ve `retention` modül sınırlarını ham çapraz tablo `JdbcClient` SQL ile atlamaktadır.
- **Güvenlik, İzolasyon & Yetkilendirme (7.0 / 10):** Tüm 8 `SecurityFilterChain` çakışmasız `@Order` önceliğine sahiptir; `v2:` AES-GCM zarf şifrelemesi (14 `EncryptionContext` amacının tamamında `realmId` + amaç/varlık AAD bağlamı), CSRF koruması, `REALM_VIEWER` salt-okunur / `privateMetadata` redaksiyonu ve gizli bilgi log/şablon hijyeni temiz doğrulanmıştır. Buna karşın **3 kritik (P0)** zafiyet (tüm giden HTTPS çağrılarında DNS-rebinding SSRF korumasını boşa çıkaran `PinnedAddressSslSocketFactory.createSocket()`, çoklu organizasyonlu kullanıcılarda organizasyon kapsamlı SCIM belirteciyle çapraz-org hesap ele geçirme/kesinti ve silinen kullanıcı/Super Admin oturumlarının canlı kalması) ile **7 yüksek değerli (P1)** yetkilendirme/MFA/hız-sınırı açığı tespit edilmiştir.
- **Veri, Eşzamanlılık, Çoklu Düğüm HA & Native/AOT (6.5 / 10):** Yeni tablolardaki bileşik `(realm_id, id)` FK'leri, `FOR UPDATE SKIP LOCKED` tabanlı webhook/BCL outbox yapısı, `DataRetentionService` içindeki `pg_try_advisory_lock` koordinasyonu, ayrı havuzsuz bağlantı üzerindeki `LISTEN/NOTIFY` önbellek geçersizleştirme ve JTE/WebAuthn4J/Jackson 3 AOT kayıtları güçlüdür. Ancak açık `@Transactional` işlemleri içinde bloklayıcı DNS ve Argon2id çalıştırılması (HikariCP havuz tıkanması), SCIM kullanıcı adlarıyla çakışan `SPRING_SESSION.PRINCIPAL_NAME VARCHAR(100)` sınırı, çoklu düğüm başlangıç/JWK anahtar üretimi yarışları, çitsiz (unfenced) outbox lease güncellemeleri, eksik sıcak sorgu/SCIM/FK indeksleri ve Docker secret desteğini kıran `compose.yaml` + `.env.local` yapılandırma sapmaları üretim HA riskleri oluşturmaktadır.

---

## 2. P0 — Critical

### P0-1 [Güvenlik] — `PinnedAddressSslSocketFactory.createSocket()` İçinde DNS-Rebinding SSRF Atlatması

- **Güven Sınırı ve Aktör:** Giden ağ sınırı (Warden sunucusu -> iç ağ / cloud metadata / loopback); Webhook hedefi, Harici OIDC/OAuth2 IdP uç noktası, OAuth2 istemci `backchannel_logout_uri` veya `jwk_set_url` yapılandırabilen delegated `REALM_ADMIN` veya realm kapsamlı `warden:admin:write` servis hesabı.
- **Dosya & Sembol:**
  - [PinnedAddressSslSocketFactory.java](../src/main/java/com/yigitucun/warden/outbound/PinnedAddressSslSocketFactory.java#L46-L54) (`createSocket()`, `createSocket(Socket, String, int, boolean)`, `connectPinned(int)` — L79–L97)
  - [PinnedOutboundHttpClient.java](../src/main/java/com/yigitucun/warden/outbound/PinnedOutboundHttpClient.java#L93-L116) (`execute(OutboundHttpRequest)`)
- **Somut Saldırı Senaryosu / Kırılan Değişmez:**
  1. `https://` URL'lerinde (`Proxy.NO_PROXY`), `PinnedOutboundHttpClient.execute` orijinal hostname'i `connectUri = uri` (L93) üzerinde bırakır ve TCP bağlantısını önceden doğrulanmış `pinnedAddress`'e sabitlemek için `PinnedAddressSslSocketFactory`'ye (L112–L113) güvenir.
  2. OpenJDK 25 `HttpURLConnection` / `HttpsURLConnection` (`sun.net.www.protocol.https.HttpsClient` ve `sun.net.NetworkClient.doConnect`), önce parametresiz `SSLSocketFactory.createSocket()` ile bağlanmamış bir soket alır, sonra `s.connect(new InetSocketAddress(server, port), connectTimeout)` çağırır ve ardından `HttpsClient.afterConnect()` aşamasında `createSocket(Socket, String, int, boolean)` ile TLS sarar.
  3. `PinnedAddressSslSocketFactory.createSocket()` sade bir `new Socket()` döndürdüğünden `connectPinned(int)` `HttpsURLConnection` için hiç çağrılmaz; `server` üzerinde **ikinci, doğrulanmamış bir DNS çözümlemesi** yapılır.
  4. TTL=0 DNS-rebinding alan adı kullanan saldırgan, önce genel bir IP döndürerek `OutboundUrlValidator.validateAndResolve` kontrolünü geçer; ikinci çözümlemede `127.0.0.1`, RFC1918/Kubernetes API veya `169.254.169.254` döndürerek Webhook, IdP discovery/JWKS/token/UserInfo, Back-Channel Logout ve uzak istemci JWKS çağrılarında DNS-rebinding SSRF korumasını atlatır.
- **Minimal Düzeltme:** `PinnedAddressSslSocketFactory.createSocket()` içinde `connect(SocketAddress endpoint, int timeout)` metodunu ezen bir `Socket` alt sınıfı döndürün; `InetSocketAddress` dışındaki uç noktaları reddedip `endpoint` içindeki host/IP bilgisini yok sayarak kesinlikle `new InetSocketAddress(this.pinnedAddress, ((InetSocketAddress) endpoint).getPort())` adresine bağlanın. `createSocket(Socket, String, int, boolean)` içindeki `this.expectedHost` tabanlı SNI ve HTTPS hostname doğrulaması korunur.

---

### P0-2 [Güvenlik / Çoklu Kiracı] — Organizasyon Kapsamlı SCIM Belirteci ile Çoklu-Org Kullanıcılarda Çapraz-Org Hesap Ele Geçirme ve Küresel Kesinti

- **Güven Sınırı ve Aktör:** Aynı realm içinde organizasyonlar arası izolasyon sınırı; Org-A kapsamlı SCIM taşıyıcı belirteci (`ScimPrincipal.isOrganizationScoped() == true`).
- **Dosya & Sembol:**
  - [ScimUserService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimUserService.java#L205-L415) (`replaceUser`, `patchUser`, `deleteUser`, `applyUserUpdate`)
  - [UserService.java](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L147-L198) (`updateScimUser`)
  - [PasswordRecoveryService.java](../src/main/java/com/yigitucun/warden/recovery/application/PasswordRecoveryService.java#L148-L162) (`requestPasswordReset`)
  - [PasswordlessAuthService.java](../src/main/java/com/yigitucun/warden/passwordless/application/PasswordlessAuthService.java#L240-L260) (L405, L505, L675)
  - [ScimGroupService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimGroupService.java#L181-L290) (`replaceGroup`, `patchGroup`)
- **Somut Saldırı Senaryosu / Kırılan Değişmez:**
  Warden aynı realm'de çoklu organizasyon üyeliğini destekler (`deleteUser:302-322` bunu `belongsToOtherOrganizations` ile kontrol eder). Ancak `replaceUser` ve `patchUser`, `applyUserUpdate` öncesinde hiçbir `belongsToOtherOrganizations` veya realm rolü kontrolü yapmaz:
  1. **Hesap Ele Geçirme:** Org-A'nın SCIM istemcisi, hem Org-A hem Org-B üyesi olan kurban için `PATCH /realms/{realm}/scim/v2/Users/{victimId}` ile `emails[0].value` değerini saldırganın e-postasına çevirir. `UserService.updateScimUser` `emailVerified = false` yapsa da ne `PasswordRecoveryService.requestPasswordReset` (L148–L156) ne de `PasswordlessAuthService` (OTP / Magic Link) `emailVerified == true` şartı arar; yalnızca `user.enabled()` kontrol eder. Saldırgan şifre sıfırlama veya passwordless giriş başlatarak kurbanın **Org-B ve tüm realm** üzerindeki hesabını ele geçirir.
  2. **Çapraz-Org DoS / Kilitleme:** Org-A SCIM istemcisi `PATCH .../Users/{victimId}` ile `{"active": false}` (L370–L374) göndererek kullanıcıyı realm genelinde devre dışı bırakır ve Org-B oturumlarını düşürür.
  3. **Org Silmede Erken Küresel Oturum Temizliği:** `deleteUser` (L297–L298), `belongsToOtherOrganizations` kontrolünden (L302) **önce** `userSessionService.revokeAllUserSessions` ve `trustedDeviceService.revokeAllDevices` çalıştırarak kurbanın Org-B oturumlarını ve güvenilen cihazlarını topluca siler.
  4. **Paylaşılan Grup Ele Geçirme:** `ScimGroupService.replaceGroup` / `patchGroup` (L186–L210), başka organizasyonlarda üyeleri bulunan bir realm grubunun `displayName` ve `scimExternalId` alanlarını Org-A belirteciyle değiştirmeye izin verir.
- **Minimal Düzeltme:**
  - `principal.isOrganizationScoped()` durumunda `belongsToOtherOrganizations(realmId, orgId, user.id())` (ve org-dışı realm rolleri) kontrolü ekleyin.
  - Çoklu-org kullanıcıda `active=false` küresel devre dışı bırakma yerine Org-A üyeliğini kaldırsın (`DELETE` semantiğiyle uyumlu); küresel giriş kimliklerinin (`email`, `userName`) değiştirilmesi `403`/`409` ile reddedilsin.
  - `deleteUser`, `belongsToOtherOrgs == true` olduğunda tüm oturum/güvenilen cihazları küresel olarak silmesin (veya iptali yalnızca `orgId` bağlamındaki oturumlara sınırlasın).
  - Realm e-posta doğrulaması açıkken `PasswordRecoveryService` ve `PasswordlessAuthService`, `user.emailVerified()` şartı arasın.
  - `ScimGroupService`, `principal.organizationId()` dışında üyeleri olan gruplarda `displayName`/`externalId` mutasyonunu reddetsin.

---

### P0-3 [Güvenlik + Mimari — Kulvar 1 & 2 Tekilleştirildi] — Silinen Kullanıcıların (Super Admin Dâhil) Aktif HTTP Oturumları ve OAuth2 Belirteçleri Canlı Kalıyor

- **Güven Sınırı ve Aktör:** Oturum/token iptal sınırı; bir yönetici tarafından silinmiş (ancak elinde mevcut `SESSION` çerezi veya OAuth2 erişim/yenileme belirteci bulunan) `master` Super Admin veya normal realm kullanıcısı.
- **Dosya & Sembol / Migrasyon:**
  - [AdminUserController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminUserController.java#L422-L454) (`performDelete`)
  - [UserApiController.java](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L324-L345) (`delete`)
  - [ScimUserService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimUserService.java#L295-L343) (`deleteUser` — doğru referans)
  - [UserService.java](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L371-L377) (`delete`)
  - [UserSessionService.java](../src/main/java/com/yigitucun/warden/session/application/UserSessionService.java#L180-L198) (`checkRevokedAndTouch`)
  - [V12__create_user_sessions.sql](../src/main/resources/db/migration/V12__create_user_sessions.sql#L11-L12) (`fk_user_sessions_user ... ON DELETE CASCADE`)
  - [V7__create_oauth2_authorizations.sql](../src/main/resources/db/migration/V7__create_oauth2_authorizations.sql#L1-L6) (`principal_name TEXT NOT NULL`, `users`'a FK yok)
- **Somut Saldırı Senaryosu / Kırılan Değişmez:**
  1. `ScimUserService.deleteUser` (L296–L297) silme öncesi `userSessionService.revokeAllUserSessions`, `trustedDeviceService.revokeAllDevices` ve `credentialService.deleteAllForUser` çağırır.
  2. Her ikisi de `userSessionService` enjekte etmiş olmasına rağmen `AdminUserController.performDelete` (L435, yalnızca `userService.delete`) ve `UserApiController.delete` (L333–L334, `credentialService.deleteAllForUser` + `userService.delete`) oturum/token iptalini **hiç çağırmaz**.
  3. `users` satırı silindiğinde `SPRING_SESSION` ve `principal_name TEXT` üzerinden tutulan `oauth2_authorizations` tabloları sağlam kalır; OIDC Back-Channel Logout gönderilmez. `user_sessions` satırları ise `V12` FK `ON DELETE CASCADE` ile silinir.
  4. Sonraki HTTP isteklerinde `UserSessionRevocationFilter` -> `UserSessionService.checkRevokedAndTouch(sessionId)` çağrıldığında `findBySessionId` boş (`Optional.empty()`) döner ve **L184–L187 `false` ("iptal edilmemiş") döndürür**.
  5. Sonuç: Silinmiş bir `master` Super Admin, `SESSION` çereziyle tüm `/admin/**` yetkilerini oturum zaman aşımına kadar kullanabilir (yeni hesap açabilir, yetki yükseltebilir); silinen kullanıcıların oturum ve refresh token'ları çalışmaya devam eder.
- **Minimal Düzeltme:**
  - `AdminUserController.performDelete`, `UserApiController.delete` ve `ScimUserService.deleteUser` çağrılarını tek bir transaksiyonel `UserLifecycleService.deleteUser(realmId, userId)` servisine (veya silme öncesi senkron `UserDeletingEvent`'e) yönlendirerek `revokeAllUserSessions` -> `revokeAllDevices` -> `deleteAllForUser` -> `userService.delete` sırasını zorunlu kılın.
  - Derinlemesine savunma: `UserSessionRevocationFilter` içinde `WardenUserDetails` taşıyan bir oturumun `user_sessions` kaydı yoksa (veya `users` satırı silinmiş/devre dışıysa) fail-closed davranıp oturumu iptal edin.

---

### P0-4 [Veri / Şema Değişmezi] — `SPRING_SESSION.PRINCIPAL_NAME VARCHAR(100)` Kısıtı 101–255 Karakterli SCIM Kullanıcılarının Girişini HTTP 500 ile Çökertiyor

- **Dosya & Sembol / Migrasyon:**
  - [V1__init_spring_session.sql](../src/main/resources/db/migration/V1__init_spring_session.sql#L8) (`SPRING_SESSION.PRINCIPAL_NAME VARCHAR(100)`)
  - [UserService.java](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L30) (`MAX_SCIM_USERNAME_LENGTH = 255`)
  - [WardenUserDetails.java](../src/main/java/com/yigitucun/warden/security/domain/WardenUserDetails.java#L144) (`getUsername()`)
- **Somut Arıza Senaryosu:** SCIM 2.0 kullanıcı sağlama 255 karaktere kadar `users.username` (`TEXT`) kabul eder. Bu kullanıcılar giriş yaptığında `JdbcIndexedSessionRepository`, `SecurityContext.getAuthentication().getName()` (`WardenUserDetails.getUsername()`) değerini `SPRING_SESSION.PRINCIPAL_NAME` sütununa yazar. 101–255 karakterli her SCIM kullanıcısında oturum kaydı PostgreSQL `ERROR: value too long for type character varying(100)` ile düşerek her giriş denemesinde HTTP 500 üretir.
- **Minimal Düzeltme:** Yeni bir Flyway migrasyonu (`V57__widen_spring_session_principal_name.sql`) oluşturun:
  ```sql
  ALTER TABLE SPRING_SESSION ALTER COLUMN PRINCIPAL_NAME TYPE VARCHAR(255);
  ```

---

### P0-5 [Veri / Eşzamanlılık] — Açık `@Transactional` Yazma İşlemleri İçinde Bloklayıcı DNS I/O ve Argon2id Çalıştırılması (HikariCP Havuz Tıkanması)

- **Dosya & Sembol:**
  - [OrganizationDomainService.java](../src/main/java/com/yigitucun/warden/organization/application/OrganizationDomainService.java#L142-L175) (`@Transactional verifyDomain` -> `dnsTxtResolver.resolveTxtRecords(...)`, `NativeDnsTxtResolver` 3s timeout'lu bloklayıcı UDP/TCP DNS sorguları)
  - [WebhookApiController.java](../src/main/java/com/yigitucun/warden/api/web/WebhookApiController.java#L79-L114) (`@Transactional create`/`update` -> `WebhookService.java:148,185` içindeki `TransactionTemplate` izolasyonunu bozarak `WebhookUrlValidator.validateAndResolve` -> bloklayıcı `InetAddress::getAllByName` çağrısını açık TX içinde tutar)
  - [ClientApiController.java](../src/main/java/com/yigitucun/warden/api/web/ClientApiController.java#L89-L177) (`@Transactional create`/`patch`) -> `OAuth2ClientService.createWithSecret` (L269) ve `update` (L393) hem `jwkSetUrl`/`backchannelLogoutUri` DNS çözümlemesini hem açık `clientSecret` için Argon2id + `2000ms`'ye kadar `Argon2Bulkhead` beklemesini açık TX içinde yürütür
  - [OAuth2ClientService.java](../src/main/java/com/yigitucun/warden/client/application/OAuth2ClientService.java#L452-L488) (`updateAuthenticationMethod` -> `executeWrite` içinde `OAuth2ClientSettingsValidator.validate` bloklayıcı DNS çağrısı)
  - [IdentityProviderService.java](../src/main/java/com/yigitucun/warden/idp/application/IdentityProviderService.java#L456-L484) (`update` -> `executeWrite` içinde en fazla 5 adet `OutboundUrlValidator.validateForSave` bloklayıcı DNS sorgusu) ve [IdentityProviderApiController.java](../src/main/java/com/yigitucun/warden/api/web/IdentityProviderApiController.java#L117) (`@Transactional patch`)
  - [UserApiController.java](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L125-L147) (`@Transactional create` -> `users` insert sonrası `credentialService.setPassword` ile Argon2id + `2000ms` `Argon2Bulkhead` beklemesini açık TX içinde çalıştırır)
  - [RealmImportService.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmImportService.java#L262-L319) (tek büyük `@Transactional` içinde N istemci Argon2id + DNS ve M IdP DNS doğrulaması)
- **Somut Arıza Senaryosu:** [application.yaml](../src/main/resources/application.yaml#L21-L23) varsayılanı `maximum-pool-size: 20` ve `connection-timeout: 5000` değeridir. Yavaş/yanıt vermeyen DNS sunucularına bakan 20 eşzamanlı Admin API isteği (veya `Argon2Bulkhead` doygunluğu altında paralel kullanıcı/istemci oluşturma çağrıları) 20 HikariCP bağlantısının tamamını 2–27 saniye boyunca tutar ve giriş, token üretimi ve oturum doğrulamalarını `SQLTransientConnectionException: Connection is not available` ile kilitler.
- **Minimal Düzeltme:**
  - `OrganizationDomainService.verifyDomain` üzerinden `@Transactional`'ı kaldırın: kısa okuma TX -> TX dışı `dnsTxtResolver.resolveTxtRecords(...)` -> kısa yazma `TransactionTemplate`.
  - `WebhookApiController.create`/`update`, `ClientApiController.create`/`patch`, `IdentityProviderApiController.patch` ve `UserApiController.create` üzerinden `@Transactional`'ı kaldırın; URL/DNS doğrulamasını ve Argon2id özetlemeyi TX dışında ön-hesaplayıp ardından tek kısa `TransactionTemplate` ile domain + audit yazımını atomik commit edin.
  - `OAuth2ClientService.updateAuthenticationMethod`, `IdentityProviderService.update` ve `RealmImportService` içinde tüm DNS doğrulamalarını ve Argon2id özetlemelerini `executeWrite` öncesine taşıyın.

---

### P0-6 [HA Yarışı] — Çoklu Düğüm Eşzamanlı Başlatmada `BootstrapAdminRunner` ve `RealmStartupImportRunner` Çökmesi

- **Dosya & Sembol:**
  - [BootstrapAdminRunner.java](../src/main/java/com/yigitucun/warden/BootstrapAdminRunner.java#L52-L100) (`@Transactional run`)
  - [RoleService.java](../src/main/java/com/yigitucun/warden/role/application/RoleService.java#L120-L125) (`getOrCreate` — `RoleAlreadyExistsException` yakalamıyor)
  - [RealmStartupImportRunner.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmStartupImportRunner.java#L58-L103) (`run`)
- **Somut Arıza Senaryosu:** Temiz bir veritabanına (veya `WARDEN_IMPORT_LOCATIONS` etkinleştirilmişken) 2+ kopya aynı anda başlatıldığında hiçbir runner PostgreSQL advisory lock almaz. İki düğüm aynı anda `realmService.create("master")`, `roleService.getOrCreate("ADMIN")`, `userService.create(admin)` veya bildirimsel import varlıkları üzerinde yarışır; ikincil düğümler `RealmAlreadyExistsException`, `RoleAlreadyExistsException` veya `DuplicateKeyException` fırlatarak açılışı düşürür (`CrashLoopBackOff`). Ayrıca `BootstrapAdminRunner.run` `@Transactional` olduğundan başlangıç TX'i içinde `credentialService.setPassword` (Argon2id) yürütür.
- **Minimal Düzeltme:** `BootstrapAdminRunner.run` ve `RealmStartupImportRunner.run` çevresinde ayrı 64-bit anahtarlarla PostgreSQL advisory lock (`pg_advisory_lock` / `pg_advisory_xact_lock`) alın; `BootstrapAdminRunner.run` üzerinden `@Transactional`'ı kaldırıp Argon2id'i TX dışına alın; `RoleService.getOrCreate` içinde `RoleAlreadyExistsException` yakalayıp kazanan satırı yeniden okuyun.

---

### P0-7 [HA Yarışı / Kriptografik Değişmez] — Çoklu Düğümde Eşzamanlı JWK İmza Anahtarı Üretimi / Rotasyonu Çift Aktif Anahtar Üretiyor

- **Dosya & Sembol / Migrasyon:**
  - [JwkKeyService.java](../src/main/java/com/yigitucun/warden/jwk/application/JwkKeyService.java#L170-L220) (`getOrCreateActiveKey`, `getActiveSigningJwk`, `rotateKey`)
  - [V6__create_jwk_keys.sql](../src/main/resources/db/migration/V6__create_jwk_keys.sql#L16) (`CREATE INDEX idx_jwk_keys_realm_active ON jwk_keys (realm_id, active)` — tekil değil)
- **Somut Arıza Senaryosu:** Yeni oluşturulan bir realm için ilk token/JWKS isteği 2+ düğüme eşzamanlı ulaştığında (veya eşzamanlı `rotateKey` çağrılarında) `jwk_keys` tablosunda kısmi tekillik kısıtı ve realm-bazlı DB kilidi bulunmadığından her iki düğüm ayrı anahtar çifti üretip `active = TRUE` olarak commit eder. Düğümler farklı aktif `kid`'lerle token imzalar ve sonraki okumalar `created_at DESC` ile kazanan satıra göre kararsız davranır.
- **Minimal Düzeltme:**
  1. Yeni bir Flyway migrasyonunda (varsa eski çift aktif kayıtları pasifleştirerek) kısmi tekil indeks oluşturun:
     ```sql
     CREATE UNIQUE INDEX uq_jwk_keys_realm_single_active ON jwk_keys (realm_id) WHERE active = TRUE;
     ```
  2. `generateKey` ve `rotateKey` içindeki `executeWrite(...)` bloğunda realm bazlı `SELECT pg_advisory_xact_lock(hashtextextended(:lockKey, 0))` alın, kilit sonrasında aktif anahtarı yeniden kontrol edin (kaybeden düğüm `getOrCreateActiveKey`/`getActiveSigningJwk` için kazananın anahtarını döndürsün) ve anahtar çifti üretimini TX dışında gerçekleştirin.

---

### P0-8 [HA Yarışı / Outbox Bütünlüğü] — Webhook ve OIDC Back-Channel Logout Sonuç Güncellemelerinde Lease Çiti (Fencing) Eksik

- **Dosya & Sembol:**
  - [WebhookDeliveryRepository.java](../src/main/java/com/yigitucun/warden/webhook/infrastructure/WebhookDeliveryRepository.java#L144-L189) (`markSucceeded`, `markFailedOrDead`)
  - [BackChannelLogoutDeliveryRepository.java](../src/main/java/com/yigitucun/warden/oauth2/infrastructure/BackChannelLogoutDeliveryRepository.java#L202-L286) (`markDelivered`, `markRetryScheduled`, `markFailed`)
- **Somut Arıza Senaryosu:** Her iki outbox `FOR UPDATE SKIP LOCKED` ve 2 dakikalık görünürlük lease'i (`next_attempt_at = now + 2m`) ile satır sahiplenir; ancak sonuç `UPDATE` sorguları yalnızca `WHERE realm_id = :realmId AND id = :id` koşulunu içerir. Düğüm A bir satırı alıp 2 dakikadan uzun duraksarsa (yavaş uzak uç nokta, GC duraklaması veya shutdown takılması), Düğüm B satırı yeniden sahiplenir ve başarıyla teslim eder (`status = 'SUCCEEDED'` / `'DELIVERED'`). Ardından Düğüm A'nın bayat isteği zaman aşımına uğradığında `markFailedOrDead` / `markRetryScheduled` başarılı durumu koşulsuz olarak `PENDING`/`FAILED` değerine geri yazar; sonuçta yinelenen teslimatlar ve bozulmuş denetim durumu oluşur.
- **Minimal Düzeltme:** Tüm sonuç güncellemelerini `AND status = 'PENDING' AND attempt_count = :expectedAttemptCount` (sahiplenme anında görülen `attempt_count` veya sahiplenmede artan `claim_version` sütunu) ile çitleyin ve `0` etkilenen satırı kaybedilmiş lease olarak ele alın.

---

## 3. P1 — High-Value Fixes

### P1-1 [Güvenlik] — Kaydedilmeyen Birincil Doğrulama Yöntemiyle Aynı-Faktör MFA Atlatması

- **Dosya & Sembol:**
  - [LoginCompletionService.java](../src/main/java/com/yigitucun/warden/security/application/LoginCompletionService.java#L360-L375) (`completeUserLogin`)
  - [PasswordlessLoginController.java](../src/main/java/com/yigitucun/warden/passwordless/web/PasswordlessLoginController.java#L348-L355) (`completePasswordlessLogin`)
  - [PasskeyLoginController.java](../src/main/java/com/yigitucun/warden/passkey/web/PasskeyLoginController.java#L228-L235) (`verify`)
  - [MfaLoginController.java](../src/main/java/com/yigitucun/warden/security/web/MfaLoginController.java#L211-L235) (ayrıca L412–L445, L495–L589)
  - [PasskeyService.java](../src/main/java/com/yigitucun/warden/passkey/application/PasskeyService.java#L427-L438) (`beginSecondFactorAuthentication`)
- **Somut Saldırı Senaryosu:** `PendingMfaAuthentication` yalnızca `(realmId, realmName, userId, username, createdAt)` saklar; birincil giriş yöntemini tutmaz.
  - **E-posta + E-posta Atlatması:** Yalnızca kurbanın e-posta kutusuna erişen saldırgan Passwordless Email OTP/Magic Link ile giriş yapar (`mfaSatisfied=false`), `/realms/{realm}/login/mfa?factor=email` seçip aynı e-posta kutusundan ikinci bir OTP alarak TOTP/WebAuthn MFA'sını atlar.
  - **UV'siz Passkey + UV'siz WebAuthn 2FA Atlatması:** Çalıntı PIN'siz/biyometrisiz FIDO2 anahtarına (`uvVerified=false`) sahip saldırgan `/login/passkey/verify` sonrası `/login/mfa?factor=webauthn` (`uvRequired=false`) adımında aynı anahtara ikinci kez dokunarak MFA'yı geçer.
- **Minimal Düzeltme:** `PendingMfaAuthentication`'a `primaryAuthMethod` (`PASSWORD`, `EMAIL_OTP`, `MAGIC_LINK`, `PASSKEY_NON_UV`, `FEDERATED_IDP`) ekleyin; `MfaLoginController`'da birincil yöntem `EMAIL_OTP`/`MAGIC_LINK` ise `EMAIL` faktörünü, `PASSKEY_NON_UV` ise UV'siz `WEBAUTHN` (veya aynı `credentialId`) faktörünü dışlayın.

### P1-2 [Güvenlik] — Passwordless E-posta Girişi İstemci ve Organizasyon SSO-Only Politikalarını Atlıyor

- **Dosya & Sembol:**
  - [PasswordlessLoginController.java](../src/main/java/com/yigitucun/warden/passwordless/web/PasswordlessLoginController.java#L144-L390) (`requestForm`, `requestSubmit`, `verifySubmit`, `magicLinkConfirm`)
  - Karşılaştırma: [ClientConnectionLoginFilter.java](../src/main/java/com/yigitucun/warden/authentication/web/ClientConnectionLoginFilter.java#L70-L82), [PasskeyLoginController.java](../src/main/java/com/yigitucun/warden/passkey/web/PasskeyLoginController.java#L114-L176), [BrokerLoginController.java](../src/main/java/com/yigitucun/warden/idp/web/BrokerLoginController.java#L242-L329)
- **Somut Saldırı Senaryosu:** Realm genelinde `passwordlessEmailOtpEnabled` veya `passwordlessMagicLinkEnabled` açıkken belirli bir organizasyon veya OAuth2 istemcisi yerel `database` bağlantısını kapatıp yalnızca kurumsal SSO'yu zorunlu kılabilir. Form, passkey ve IdP broker yolları `ClientConnectionService` ve `OrganizationLookup.intersectOrganizationConnections` kontrolü yaparken `PasswordlessLoginController` hiçbir uç noktada bu kontrolü yapmaz. Kullanıcı doğrudan `/realms/{realm}/login/email` üzerinden giriş yapıp `LoginCompletionService` ile bekleyen OAuth2/org akışına yönlendirilir.
- **Minimal Düzeltme:** `PasswordlessLoginController`'ın başlatma ve doğrulama/tamamlama adımlarına `ClientConnectionService` + `OrganizationAuthContextService` yerel bağlantı kontrolünü ekleyin.

### P1-3 [Güvenlik] — Super Admin Rol İptali Aktif Oturumlara Yansımıyor (`AdminAccessService.isSuperAdmin()` Bayat Oturum Yetkisi Okuyor)

- **Dosya & Sembol:**
  - [AdminAccessService.java](../src/main/java/com/yigitucun/warden/security/application/AdminAccessService.java#L58-L64) (`isSuperAdmin`)
  - [RoleService.java](../src/main/java/com/yigitucun/warden/role/application/RoleService.java#L244-L256) (`removeRoleFromUser`)
  - [GroupService.java](../src/main/java/com/yigitucun/warden/group/application/GroupService.java#L201-L208) (`delete`), L360–L369 (`removeMember`), L510–L519 (`removeRole`)
- **Somut Saldırı Senaryosu:** Delegated admin yetkileri her istekte PostgreSQL'den canlı sorgulanırken `isSuperAdmin()` yalnızca `SPRING_SESSION` içinde serileştirilmiş `authentication.getAuthorities()` listesine bakar; `ROLE_ADMIN` veya yönetici grubu kaldırıldığında aktif oturumlar iptal edilmez. Yetkisi geri alınan bir `master` Super Admin, oturumu süresince tüm `/admin/**` yetkilerini korur ve kendine yeniden `ADMIN` rolü atayabilir.
- **Minimal Düzeltme:** `AdminAccessService.isSuperAdmin()` içinde `master` realm `ADMIN` üyeliğini canlı (veya `CacheInvalidationService` ile geçersizleştirilen kısa ömürlü önbellekle) doğrulayın ve `master` realm'inde `ROLE_ADMIN` kaldırıldığında ilgili kullanıcının aktif oturumlarını iptal edin.

### P1-4 [Güvenlik] — Delegated `REALM_ADMIN`, Realm Config Import (`UPSERT`) ile Super-Admin-Only Realm Durum Korumasını Atlatıyor

- **Dosya & Sembol:**
  - [AdminAccessService.java](../src/main/java/com/yigitucun/warden/security/application/AdminAccessService.java#L258-L265) (`authorizeAdminRequest`)
  - [AdminRealmController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminRealmController.java#L322-L324) (`importConfig`)
  - [RealmImportService.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmImportService.java#L964-L966) (`applyRealmSettings`)
- **Somut Saldırı Senaryosu:** `/admin/realms/{slug}/status` Super Admin'e kısıtlıdır, ancak delegated `REALM_ADMIN` kullanıcıları `POST /admin/realms/{slug}/import` çağırabilir. `{"formatVersion":"1","realm":{"slug":"<slug>","enabled":false}}` ve `strategy=UPSERT` gönderildiğinde `RealmImportService.applyRealmSettings` L964–L966 doğrudan `realmService.setEnabled(current.id(), cfg.enabled())` çağırarak Super Admin'in koruduğu realm durumunu açıp kapatabilir.
- **Minimal Düzeltme:** `RealmImportService.importConfigForRealm` metoduna `boolean allowRealmStatusChange` (yalnızca Super Admin / `master` Admin API istemcisi için `true`) parametresi ekleyin ve `false` iken `cfg.enabled()` değişikliğini reddedin veya yok sayın.

### P1-5 [Güvenlik] — Hız Sınırı (`RateLimitingFilter`) ve IP Engel (`IpBlockEnforcementFilter`) Kör Noktaları

- **Dosya & Sembol:**
  - [ScimSecurityConfiguration.java](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimSecurityConfiguration.java#L27-L74) (`scimSecurityFilterChain`)
  - [RateLimitingFilter.java](../src/main/java/com/yigitucun/warden/ratelimit/web/RateLimitingFilter.java#L145) (L317–L334)
  - [IpBlockEnforcementFilter.java](../src/main/java/com/yigitucun/warden/attackprotection/web/IpBlockEnforcementFilter.java#L475-L488)
- **Somut Saldırı Senaryosu:** Her iki filtre `FilterRegistrationBean.setEnabled(false)` ile otomatik servlet kaydını kapattığından yalnızca açıkça eklendikleri zincirlerde çalışır. `scimSecurityFilterChain` her iki filtreyi de eklemediği için engellenmiş IP'ler `/realms/{realm}/scim/v2/**` üzerinde sınırsız istek gönderebilir. Ana zincirde `IpBlockEnforcementFilter` sabit yol listesi `/login/discover`, `/login/email`, `/login/email/verify`, `/login/email/resend`, `/login/magic`, `/login/mfa/webauthn/*`, `/login/organization`, `/waitlist`, `/verify-email/code`, `/resend-verification` yollarını; `RateLimitingFilter` ise `/login/mfa/webauthn/options`, `/login/mfa/webauthn/verify`, `/login/organization` ve `/scim/v2/**` yollarını kapsam dışında bırakır.
- **Minimal Düzeltme:** `ScimSecurityConfiguration.scimSecurityFilterChain` içine `RateLimitingFilter` ve `IpBlockEnforcementFilter` ekleyin; iki filtrenin eşleştirme listelerini tek bir kanonik listede birleştirerek eksik tüm uç noktaları kapsayın.

### P1-6 [Güvenlik] — Özel SMTP Sunucu Ayarlarında SSRF / Loopback / Metadata IP Koruması Eksik

- **Dosya & Sembol:**
  - [RealmSmtpService.java](../src/main/java/com/yigitucun/warden/email/application/RealmSmtpService.java#L258-L264) (`saveSettings`)
  - [SmtpEmailSender.java](../src/main/java/com/yigitucun/warden/email/infrastructure/SmtpEmailSender.java#L132-L177) (`createMailSender`)
  - [AdminEmailController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminEmailController.java#L234-L260) (`sendTestEmail`)
  - [SmtpApiController.java](../src/main/java/com/yigitucun/warden/api/web/SmtpApiController.java#L45-L93)
- **Somut Saldırı Senaryosu:** Webhook, IdP, BCL ve JWKS'in aksine `RealmSmtpService` herhangi bir `host` (`127.0.0.1`, `::1`, `169.254.169.254`, iç konteyner/RFC1918 IP) ve `1..65535` portunu kabul eder. Delegated `REALM_ADMIN` veya `warden:admin:write` istemcisi `POST /admin/realms/{realm}/email/test` (veya `/api/v1/realms/{realm}/smtp/test`) üzerinden farklı bağlantı/protokol/timeout yanıtlarıyla iç ağ port taraması ve servis keşfi yapabilir.
- **Minimal Düzeltme:** Özel SMTP host/IP değerlerini `OutboundUrlValidator` kurallarıyla (varsayılan `warden.email.allow-insecure-targets=false` anahtarıyla) doğrulayın ve JavaMail soket fabrikasını doğrulanmış IP'ye sabitleyin.

### P1-7 [Güvenlik] — Kimliksiz Passkey Options Uç Noktası `preventUserEnumeration` Ayarını Atlayarak Hesap & Credential ID Sızdırıyor

- **Dosya & Sembol:**
  - [PasskeyLoginController.java](../src/main/java/com/yigitucun/warden/passkey/web/PasskeyLoginController.java#L106-L135) (`options`)
  - [PasskeyService.java](../src/main/java/com/yigitucun/warden/passkey/application/PasskeyService.java#L440-L476) (`beginAuthentication`)
- **Somut Saldırı Senaryosu:** Realm `preventUserEnumeration = true` olsa bile kimliksiz bir saldırgan `POST /realms/{realm}/login/passkey/options` isteğine `{"username": "<hedef>"}` gönderdiğinde kullanıcı varsa ve passkey'i kayıtlıysa `allowCredentials` içinde gerçek WebAuthn credential ID ve transport bilgileri, aksi hâlde boş liste döner.
- **Minimal Düzeltme:** `preventUserEnumeration` açıkken (veya keşfedilebilir passkey girişinde koşulsuz olarak) `allowCredentials` alanını boş bırakın (Warden'ın hâlihazırda desteklediği discoverable credential / resident key akışını kullanın).

### P1-8 [Mimari / Döngüler] — 17 Modüllü Donmuş SCC Paket Döngüleri (68 Bytecode + 1 Gizli Kaynak Kenarı)

- **Dosya & Sembol:**
  - [archunit_store/b994d3ab-b9ea-4b21-a33d-7420527c010e](../src/test/resources/archunit_store/b994d3ab-b9ea-4b21-a33d-7420527c010e) (`68` donmuş kenar, **0 bayat**)
  - [WardenArchitectureTest.java](../src/test/java/com/yigitucun/warden/architecture/WardenArchitectureTest.java#L53-L207)
  - [IpBlockEnforcementFilter.java](../src/main/java/com/yigitucun/warden/attackprotection/web/IpBlockEnforcementFilter.java#L21) -> `SecurityConfiguration.{CONTENT_SECURITY_POLICY, PERMISSIONS_POLICY}` (`javac` sabit içi yerleştirme yüzünden bytecode'da görünmez)
- **Risk:** `SCC #1` (`accesscontrol`, `invitation` — 2 kenar) ve `SCC #2` (`attackprotection`, `audit`, `client`, `email`, `forwardauth`, `idp`, `mfa`, `oauth2`, `organization`, `passkey`, `ratelimit`, `resourceserver`, `security`, `session`, `web` — 67 kaynak / 66 bytecode kenarı) birbirine erişilebilir olduğundan ArchUnit bu 15 çekirdek modül arasındaki yeni istenmeyen bağımlılıkları tespit edemez.
- **Doğrulanmış 10 Adımlı Minimal Kesim Planı (69 -> 0 Döngü Kenarı; `email -> client` ayrıca kesilmeden kendiliğinden çözülür):**

| Adım | Hedef Döngü Kenarı | Canlı Kaynak Kanıtı (`ClassA -> ClassB`) | En Düşük Riskli Kesim Noktası | Kurtarılan Modüller (Kenar) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `accesscontrol -> invitation` (2) | [WaitlistService.java:16-17](../src/main/java/com/yigitucun/warden/accesscontrol/application/WaitlistService.java#L16-L17) -> `UserInvitationService`; tersi [InvitationAcceptanceService.java:8-10](../src/main/java/com/yigitucun/warden/invitation/application/InvitationAcceptanceService.java#L8-L10), [InvitationAcceptController.java:7](../src/main/java/com/yigitucun/warden/invitation/web/InvitationAcceptController.java#L7) | `Waitlist*` sınıflarını `accesscontrol`'den ayrı `waitlist` paketine (veya `invitation`'a) taşıyın | `accesscontrol`, `invitation` (**SCC #1 biter**, 69->67) |
| **2** | `web -> security` (1) | [WardenErrorController.java:9,77,80](../src/main/java/com/yigitucun/warden/web/WardenErrorController.java#L77-L80) -> `LoginCompletionService` | `web` içine 2 metodlu `ErrorPortalLinkResolver` SPI ekleyin (veya controller'ı `security.web`'e taşıyın) | `web` (67->59) |
| **3** | `audit -> {attackprotection, client, mfa, security}` (8) | [AuthenticationAuditListener.java:5-14](../src/main/java/com/yigitucun/warden/audit/application/AuthenticationAuditListener.java#L5-L14), [AuditLogService.java:15,103](../src/main/java/com/yigitucun/warden/audit/application/AuditLogService.java#L103) | `AuthenticationAuditListener`'ı `security.application`'a taşıyın; `AuditLogService:103`'ü 1 metodlu `AuditActorIdResolver` SPI'ye çevirin | `audit`, `ratelimit` (59->43) |
| **4** | `session -> oauth2` (2), `organization -> oauth2` (1) | [UserSessionService.java:11-12,288-316](../src/main/java/com/yigitucun/warden/session/application/UserSessionService.java#L288-L316) -> `BackChannelLogoutService` / `OAuth2AuthorizationCleanupService`; [OrganizationAuthContextService.java:13,220-230](../src/main/java/com/yigitucun/warden/organization/application/OrganizationAuthContextService.java#L220-L230) -> `OrganizationParameterSupport` | `UserSessionService`'ten `UserSessionsRevokedEvent` yayınlayıp `oauth2`'de dinleyin; `OrganizationParameterSupport` saf ayrıştırmasını `organization.domain`'e taşıyın | `oauth2`, `session`, `resourceserver` (43->31) |
| **5** | `forwardauth -> security` (1) | [ForwardAuthController.java:16,84,153](../src/main/java/com/yigitucun/warden/forwardauth/web/ForwardAuthController.java#L84-L153) -> `WardenUserDetails`; [LoginController.java:26](../src/main/java/com/yigitucun/warden/security/web/LoginController.java#L26) -> `ForwardAuthController.REDIRECT_PARAM` | Salt-okunur `RealmPrincipal` arayüzünü `security` altına indirin; `LoginController`'daki `REDIRECT_PARAM` importunu kaldırın (`LoginCompletionService:60`'ta zaten var) | `forwardauth` (31->29) |
| **6** | `email -> security` (1) | [EmailTemplateRenderer.java:12,120,169](../src/main/java/com/yigitucun/warden/email/application/EmailTemplateRenderer.java#L120-L169) -> `SafeRedirectValidator` | Saf statik `SafeRedirectValidator`'ı `web` paketine taşıyın | `email` çıkışı hazırlanır (29->28) |
| **7** | `idp -> {attackprotection, client, organization, security, passkey}` (17) | [BrokerLoginController.java:13-43](../src/main/java/com/yigitucun/warden/idp/web/BrokerLoginController.java#L13-L43), [AccountIdentityLinkingController.java:16](../src/main/java/com/yigitucun/warden/idp/web/AccountIdentityLinkingController.java#L16), [FederatedIdentityService.java:20,128](../src/main/java/com/yigitucun/warden/idp/application/FederatedIdentityService.java#L128) | `BrokerLoginController` -> `security.web`, `AccountIdentityLinkingController` -> `account.web`; `PasskeyService.hasPasskeys` için `PasskeyPresenceChecker` SPI ekleyin | `idp`, `client`, `email` (28->12) |
| **8** | `passkey -> {attackprotection, client, organization, security, mfa}` (15) | [PasskeyLoginController.java:3-23](../src/main/java/com/yigitucun/warden/passkey/web/PasskeyLoginController.java#L3-L23), [AccountPasskeyController.java:5-17](../src/main/java/com/yigitucun/warden/passkey/web/AccountPasskeyController.java#L5-L17), [PasskeyService.java:39,634](../src/main/java/com/yigitucun/warden/passkey/application/PasskeyService.java#L634) <-> [EmailMfaService.java:26,173-206](../src/main/java/com/yigitucun/warden/mfa/application/EmailMfaService.java#L173-L206) | Controller'ları `security.web`/`account.web`/`admin.web`'e taşıyın; `PasskeyService <-> EmailMfaService/TotpMfaService` döngüsünü tek `MfaFactorRegistry` SPI ile çözün | `passkey`, `mfa` (12->5) |
| **9** | `organization -> {attackprotection, security}` (4) | [OrganizationAuthContextService.java:9](../src/main/java/com/yigitucun/warden/organization/application/OrganizationAuthContextService.java#L9), [OrganizationDiscoveryController.java:5,15-16](../src/main/java/com/yigitucun/warden/organization/web/OrganizationDiscoveryController.java#L5-L16) | Genel HTTP yardımcıları `ClientKeyResolver` (`Predicate<String>` overload) ve `ClientIpResolver`'ı `attackprotection.web`'den `web`'e taşıyın; `OrganizationDiscoveryController`'ı `security.web`'e alın | `organization` (**`archunit_store` 0 ihlal**, 5->2) |
| **10** | `attackprotection -> security` (1, kaynak-seviye) | [IpBlockEnforcementFilter.java:21,211,215](../src/main/java/com/yigitucun/warden/attackprotection/web/IpBlockEnforcementFilter.java#L211-L215) -> `SecurityConfiguration.{CONTENT_SECURITY_POLICY, PERMISSIONS_POLICY}` | CSP/Permissions sabitlerini `web` paketinde `SecurityHeaders` sınıfına taşıyın | `attackprotection`, `security` (**0 döngü**) |

### P1-9 [Mimari / Güvenlik Sapması] — 4 Yüzeyde Çoğaltılmış Kullanıcı Devre Dışı Bırakma & Atomik Olmayan Oluşturma

- **Dosya & Sembol:**
  - [ScimUserService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimUserService.java#L370-L374) (`applyUserUpdate` — doğru referans: disable + oturum/OAuth2 iptali + `trustedDeviceService.revokeAllDevices`)
  - [AdminUserController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminUserController.java#L109-L165) (`create`) ve L315–L318 (`setEnabled` — güvenilen cihazları silmiyor)
  - [UserApiController.java](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L305-L309) (`patch` — güvenilen cihazları silmiyor)
  - [BulkUserImportService.java](../src/main/java/com/yigitucun/warden/userimport/application/BulkUserImportService.java#L297-L299) (`applyPlannedActions` — hem oturum/OAuth2 iptalini hem güvenilen cihaz silmeyi atlıyor)
- **Risk / Senaryo:**
  1. `BulkUserImportService` (`UPSERT` ile `enabled=false`) yalnızca `userService.setEnabled` çağırır; aktif oturumlar, OAuth2 refresh token'lar ve güvenilen cihazlar canlı kalır. `AdminUserController.setEnabled` ve `UserApiController.patch` ise oturumları iptal eder fakat güvenilen MFA cihaz çerezlerini silmez.
  2. `AdminUserController.create` `@Transactional` değildir (`userService.create`, `credentialService.setPassword`, `auditLogService.recordForActor` üç ayrı TX'te çalışır): `setPassword` (`PasswordHashingOverloadedException` vb.) başarısız olursa şifresiz ve denetim kayıtsız yetim kullanıcı commit edilir.
- **Minimal Düzeltme:** Tüm oluşturma, devre dışı bırakma ve silme geçişlerini tek bir `UserLifecycleService` arkasında toplayın (Argon2id TX dışı ön-özetleme + atomik yazma TX + tek tip oturum/OAuth2/cihaz iptali).

### P1-10 [Mimari / Sınır İhlalleri] — Tutarsız MFA Son-Faktör Kontrolü, Persistence/Infrastructure Atlatan Controller'lar ve Çapraz Modül Ham SQL

- **Dosya & Sembol:**
  - **MFA Son-Faktör Sapması:** [PasskeyService.java](../src/main/java/com/yigitucun/warden/passkey/application/PasskeyService.java#L634-L639) (`removePasskey`) yalnızca `realm.mfaRequired() && !totpMfaService.isMfaEnabled(...)` kontrol eder; Email MFA kayıtlı kullanıcıların son passkey'ini silmesini yanlışlıkla engeller ve `MfaPolicy.ADMINS_ONLY` politikasını yok sayar ([AccountMfaController.java:132-135](../src/main/java/com/yigitucun/warden/account/web/AccountMfaController.java#L132-L135) ile çelişir).
  - **ArchUnit'ten Kaçan Web Controller'lar:** [OAuth2ConsentController.java](../src/main/java/com/yigitucun/warden/oauth2/web/OAuth2ConsentController.java#L27-L121), [OAuth2DeviceVerificationController.java](../src/main/java/com/yigitucun/warden/oauth2/web/OAuth2DeviceVerificationController.java#L18-L312) ve [AccountProfileController.java](../src/main/java/com/yigitucun/warden/account/web/AccountProfileController.java#L29-L100), `RegisteredClientRepository` ve `oauth2.infrastructure.WardenOAuth2Authorization*Service` sınıflarını doğrudan çağırarak `WardenArchitectureTest.webLayerMustNotDependOnPersistence` (L53–L63) kuralını atlar (ayrıca `KNOWN_SCOPES` ve `requirePrincipalInRealm` yinelenir).
  - **Çapraz `.infrastructure.` / `.web.` Sızıntıları:** `attackprotection.web.{ClientKeyResolver, ClientIpResolver}` (**11 modül**), `security.infrastructure.WardenCspHeaderWriter` (**5 modül**), `oauth2.infrastructure.AuthorizationServerConfiguration` (sabitler için `api.security`), `jwk.infrastructure.WardenJwtDecoder` (`api.security`, `oauth2.infrastructure`), `ratelimit.infrastructure.WardenRateLimitProperties` (`idp.web`) tarafından doğrudan import edilir.
  - **Modül Dışı Ham `JdbcClient` SQL:** [MasterKeyReencryptionService.java](../src/main/java/com/yigitucun/warden/maintenance/application/MasterKeyReencryptionService.java#L18-L110) (`6` farklı modülün tablosuna 1.095 satırlık kopyalanmış CAS SQL), [DataRetentionService.java](../src/main/java/com/yigitucun/warden/retention/application/DataRetentionService.java#L27-L130) (`10` modülün `13` tablosuna ham `DELETE`), [WellKnownAppLinksQueryRepository.java](../src/main/java/com/yigitucun/warden/wellknown/infrastructure/WellKnownAppLinksQueryRepository.java), ve `application/` içinde ham `JdbcClient` kullanan `CredentialService`, `OAuth2AuthorizationCleanupService`, `RefreshTokenReuseService`, `CacheInvalidationService`. Yeni şifreli sütun veya geçici tablo eklendiğinde rotasyon/temizlik sessizce atlanmaktadır (örn. P1-13 `email_mfa_challenges`).
- **Minimal Düzeltme:** `MfaFactorRegistry`, `OAuth2ConsentApplicationService` / `OAuth2DeviceVerificationService`, `ReencryptableTableMigrator` ve `RetentionCleanupTarget` SPI'lerini tanımlayın; `ClientIpResolver`, `ClientKeyResolver` ve `WardenCspHeaderWriter`'ı `web` paketine taşıyın; `WardenArchitectureTest`'e `..web..` -> `..infrastructure..` ve `RegisteredClientRepository` yasağı ekleyin.

### P1-11 [Mimari / God Sınıflar & Validasyon Sapması] — En Büyük God Sınıflar ve 5 Farklı E-posta/Kullanıcı Adı Normalizasyonu

Kod tabanında **80 dosya > 450 satır** ve **18 Spring bileşeni > 10 bağımlılık** içerir (birleşim `85` dosya). Öne çıkan başlıca sınıflar:

| Sınıf (under `com.yigitucun.warden`) | Satır | Bağımlılık | Karışan Sorumluluklar | Önerilen Bölünme |
| :--- | ---: | :---: | :--- | :--- |
| [Realm.java](../src/main/java/com/yigitucun/warden/realm/domain/Realm.java) | **1.718** | `record(42)` | Şifre, brute-force, self-service, MFA, güvenilen cihaz, linking, device TTL, HRD | `@Embedded.Empty` alt değer kayıtları (`PasswordPolicy`, `MfaSettings`, `SelfServiceSettings`, `OAuth2DeviceSettings`) |
| [RealmImportService.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmImportService.java) | **1.654** | **14 / 15** | Placeholder çözümleme, ön doğrulama, çakışma stratejisi ve 13 modül upsert | `PlaceholderResolver` + bölüm bazlı `RealmSectionImporter` bean'leri |
| [OrganizationService.java](../src/main/java/com/yigitucun/warden/organization/application/OrganizationService.java) | **1.409** | 9 / 11 | Org CRUD, branding, metadata, üyelik/roller, gruplar, IdP, app/M2M politikaları | `OrganizationCoreService`, `OrganizationMembershipService`, `OrganizationAccessService` |
| [RealmConfigDocument.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmConfigDocument.java) | **1.355** | `record` | Tüm export/import şema kayıtları tek dosyada | `realmconfig/application/schema/` altına bölüm bazlı dosyalar |
| [OAuth2Client.java](../src/main/java/com/yigitucun/warden/client/domain/OAuth2Client.java) | **1.337** | `record(35)` | Auth, grant, TTL, mobile app ID, org ayarları, BCL, claim template | `@Embedded.Empty` alt kayıtlar (`ClientTokenSettings`, `ClientMobileAppIds`, `ClientAuthConfig`, `ClientOrgSettings`) |
| [OrganizationQueryRepository.java](../src/main/java/com/yigitucun/warden/organization/infrastructure/OrganizationQueryRepository.java) | **1.322** | 1 (`JdbcClient`) | 18 tablo üzerinde ham SQL | Membership / Access / Summary sorgu depoları |
| [AuthorizationServerConfiguration.java](../src/main/java/com/yigitucun/warden/oauth2/infrastructure/AuthorizationServerConfiguration.java) | **1.286** | **27** (`@Bean`) | Protokol zinciri, JWT encoder/decoder, customizer, 2 iç servlet filtresi | `OAuth2TokenCustomizerConfiguration`, `OAuth2AuthorizationEndpointConfigurer`, üst seviye filtre sınıfları |
| [MasterKeyReencryptionService.java](../src/main/java/com/yigitucun/warden/maintenance/application/MasterKeyReencryptionService.java) | **1.095** | 4 / 5 | 6 modülün tablosu için 6 kopya CAS SQL | `ReencryptableTableMigrator` SPI + ortak batch-CAS yardımcısı |
| [AdminAttackProtectionController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminAttackProtectionController.java) | **1.005** | 8 | Brute-force, şüpheli IP, sızdırılmış şifre, bot tespiti, kayıt koruması | `AdminBotDetectionController`, `AdminBruteForceController`, `AdminBreachedPasswordController`, `AdminSignupProtectionController` |
| [OrganizationApiController.java](../src/main/java/com/yigitucun/warden/api/web/OrganizationApiController.java) | **967** | 4 | Tüm org REST uç noktaları tek controller'da | Core / Membership / Access API controller'ları |
| [AdminGroupController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminGroupController.java) | **944** | 7 | Grup CRUD + üye/rol sayfalama ve HTMX parçaları | `AdminGroupMembershipController`, `AdminGroupRoleController` |
| [OAuth2ClientService.java](../src/main/java/com/yigitucun/warden/client/application/OAuth2ClientService.java) | **937** | **11** | CRUD, random ID/secret, rotasyon, önbellek, claim template, org M2M | `OAuth2ClientQueryService` + `OAuth2ClientCredentialService` delegasyonu |
| [BrokerLoginController.java](../src/main/java/com/yigitucun/warden/idp/web/BrokerLoginController.java) | **873** | **13 / 15** | Broker akışı, PKCE/state/nonce, callback, rate-limit, attack protection, org politikası | `security.web`'e taşıma + `BrokerCallbackOrchestrationService` |
| [RealmExportService.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmExportService.java) | **719** | **14 / 15** | 13 modülü okuyup `RealmConfigDocument`'a eşleme | Bölüm bazlı `RealmSectionExporter` bean'leri |
| [LoginCompletionService.java](../src/main/java/com/yigitucun/warden/security/application/LoginCompletionService.java) | **768** | **13 / 15** | Yetki, MFA kapısı, güvenilen cihaz, org kontrolü, oturum, yönlendirme | `PostAuthMfaGateService`, `LoginSessionEstablishmentService`, `PostLoginRedirectResolver` |
| [MfaLoginController.java](../src/main/java/com/yigitucun/warden/security/web/MfaLoginController.java) | **770** | **11 / 12** | TOTP, kurtarma kodu, Email MFA, WebAuthn MFA, güvenilen cihaz | `PasskeyMfaController` + `MfaChallengeOrchestrator` |
| [AdminUserViewSupport.java](../src/main/java/com/yigitucun/warden/admin/web/AdminUserViewSupport.java) | **612** | **16** | 16 servis toplayıcısı + şifre validasyon yardımcıları | Sekme bazlı `AdminUserDetailAssembler` + `AdminPasswordInputValidator` |
| [AccountProfileController.java](../src/main/java/com/yigitucun/warden/account/web/AccountProfileController.java) | **559** | **16** | Profil, e-posta, dil, oturum, bağlı OAuth2 uygulama, harici kimlik | `AccountProfileController`, `AccountConnectedAppsController`, `AccountLinkedIdentitiesController` |
| [SecurityConfiguration.java](../src/main/java/com/yigitucun/warden/security/infrastructure/SecurityConfiguration.java) | **397** | **17** (`@Bean`) | Ana zincirde 17 işbirlikçi bağlama | `WardenSecurityFilters` / `SecurityFilterChainCustomizer` bean'leri |

- **5 Tutarsız E-posta/Kullanıcı Adı Normalizasyonu:**
  - [EmailIdentifierNormalizer.java:16-48](../src/main/java/com/yigitucun/warden/accesscontrol/application/EmailIdentifierNormalizer.java#L16-L48) (sondaki DNS noktasını kırpar, `..` reddeder)
  - [UserService.java:32-33,541-570](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L541-L570) (`firstName`/`lastName` üst sınırı yok)
  - [BulkUserImportService.java:41-45,348-375](../src/main/java/com/yigitucun/warden/userimport/application/BulkUserImportService.java#L348-L375) (`MAX_NAME_LENGTH = 128` ekler)
  - [FederatedIdentityService.java:36,522](../src/main/java/com/yigitucun/warden/idp/application/FederatedIdentityService.java#L522) (`user@foo..bar` kabul edip `UserService.create`'te patlatır)
  - [ScimUserPayloadParser.java:19,84](../src/main/java/com/yigitucun/warden/scim/application/ScimUserPayloadParser.java#L19) ve [RealmSmtpService.java:39,434](../src/main/java/com/yigitucun/warden/email/application/RealmSmtpService.java#L39)
- **Minimal Düzeltme:** Tek bir kanonik `EmailAddressNormalizer` / `UserInputValidator` çıkarıp 6 sınıfı ona bağlayın; 5 controller'da tekrarlanan bot-challenge bağımlılıklarını `BotChallengeGateService`, 4 e-posta bağımlılığını (`RegistrationService` / `PasswordRecoveryService`) `RealmEmailDispatcher` cephesinde birleştirin.

### P1-12 [Veri / İndeksler] — Eksik Sıcak İptal Sorgusu, SCIM Fonksiyonel `LOWER(...)` ve Alt FK İndeksleri

- **Dosya & Sembol / Migrasyon:**
  - **Sıcak OAuth2 İptal Taraması:** [OAuth2AuthorizationCleanupService.java:25-35](../src/main/java/com/yigitucun/warden/oauth2/application/OAuth2AuthorizationCleanupService.java#L25-L35) her şifre sıfırlama/oturum iptali/devre dışı bırakmada `WHERE realm_id = :realmId AND principal_name = :principalName AND status <> 'REVOKED'` çalıştırır; [V42__oauth2_refresh_token_reuse_detection.sql:17-21](../src/main/resources/db/migration/V42__oauth2_refresh_token_reuse_detection.sql#L17-L21) yalnızca `(realm_id, authorization_id)` ve `(expires_at)` indekslediğinden tam tablo taraması yapılır.
  - **SCIM Fonksiyonel İndeks Eksikleri:** [ScimUserQueryRepository.java:296-310](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimUserQueryRepository.java#L296-L310) ve [ScimGroupQueryRepository.java:395-413](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimGroupQueryRepository.java#L395-L413) `LOWER(scim_external_id) = :p0` ve `LOWER(g.name) = :p0` üretir; [V56__scim_provisioning.sql:39-50](../src/main/resources/db/migration/V56__scim_provisioning.sql#L39-L50) ve [V20__create_groups_and_client_groups_claim.sql](../src/main/resources/db/migration/V20__create_groups_and_client_groups_claim.sql) indeksleri büyük/küçük harf duyarlıdır.
  - **İndekssiz `ON DELETE CASCADE` / `ON DELETE SET NULL` Çocuk FK'leri:**
    - `oidc_backchannel_logout_deliveries (realm_id, user_id)` ([V46:59-61](../src/main/resources/db/migration/V46__oidc_backchannel_logout.sql#L59-L61), [V56:53-57](../src/main/resources/db/migration/V56__scim_provisioning.sql#L53-L57))
    - `oauth2_refresh_token_history (realm_id, registered_client_id)` ([V42:12-13](../src/main/resources/db/migration/V42__oauth2_refresh_token_reuse_detection.sql#L12-L13))
    - `user_invitations (realm_id, inviter_user_id)`, `(realm_id, client_id)` ve `user_invitation_roles (realm_id, role_id)` ([V38:18-40](../src/main/resources/db/migration/V38__user_invitations_and_email_mfa.sql#L18-L40))
    - `user_invitation_org_roles (realm_id, organization_id, role_id)` ([V39:235-236](../src/main/resources/db/migration/V39__organizations.sql#L235-L236))
    - `realm_waitlist_entries (realm_id, reviewed_by)` ([V43:28-29](../src/main/resources/db/migration/V43__access_mode_waitlist_and_signup_protection.sql#L28-L29))
    - `delegated_realm_admins (granted_by_user_id)` ([V49:14](../src/main/resources/db/migration/V49__delegated_realm_admins.sql#L14))
- **Minimal Düzeltme:** Yeni bir Flyway migrasyonunda aşağıdaki indeksleri (ve eksik çocuk FK indekslerini, nullable `SET NULL` sütunlarda `WHERE col IS NOT NULL` kısmi indeks olarak) ekleyin:
  ```sql
  CREATE INDEX idx_ort_history_realm_principal_unrevoked
      ON oauth2_refresh_token_history (realm_id, principal_name)
      WHERE status <> 'REVOKED';
  CREATE INDEX idx_users_realm_lower_scim_external_id
      ON users (realm_id, LOWER(scim_external_id))
      WHERE scim_external_id IS NOT NULL;
  CREATE INDEX idx_groups_realm_lower_scim_external_id
      ON groups (realm_id, LOWER(scim_external_id))
      WHERE scim_external_id IS NOT NULL;
  CREATE INDEX idx_groups_realm_lower_name
      ON groups (realm_id, LOWER(name));
  ```

### P1-13 [Veri / Şema & Saklama] — `email_mfa_challenges` Sınırsız Büyüme + `fk_jwk_keys_realm`/`fk_ort_history_realm` Yüzünden Realm Silinememesi

- **Dosya & Sembol / Migrasyon:**
  - [V38__user_invitations_and_email_mfa.sql:65-86](../src/main/resources/db/migration/V38__user_invitations_and_email_mfa.sql#L65-L86) ve [DataRetentionService.java:142-177](../src/main/java/com/yigitucun/warden/retention/application/DataRetentionService.java#L142-L177)
  - [V6__create_jwk_keys.sql:11](../src/main/resources/db/migration/V6__create_jwk_keys.sql#L11), [V42__oauth2_refresh_token_reuse_detection.sql:11](../src/main/resources/db/migration/V42__oauth2_refresh_token_reuse_detection.sql#L11), [RealmService.java:673-683](../src/main/java/com/yigitucun/warden/realm/application/RealmService.java#L673-L683)
- **Somut Arıza Senaryosu:**
  1. `email_mfa_challenges` tablosunun `expires_at` / `consumed_at` indeksi yoktur ve `DataRetentionService.runCleanup()` tarafından hiç temizlenmez; süresi dolmuş satırlar süresiz birikir.
  2. `jwk_keys` ilk JWKS/token isteğinde otomatik oluşur ve silme operasyonu yoktur; `fk_jwk_keys_realm` ve `fk_ort_history_realm` üzerinde `ON DELETE CASCADE` olmadığından bir kez token/JWKS üretmiş bir realm, tüm kullanıcı/istemci/rolleri silinse bile UI ve API'den (`409 Conflict` / `DataIntegrityViolationException`) bir daha silinemez.
- **Minimal Düzeltme:** Migrasyonda `CREATE INDEX idx_email_mfa_challenges_expires_at ON email_mfa_challenges (expires_at);` ekleyip `DataRetentionService.runCleanup()` içine toplu silme adımı koyun; `fk_jwk_keys_realm` ve `fk_ort_history_realm` kısıtlarını `ON DELETE CASCADE` yapın (`users`/`oauth2_clients`/`roles` FK'leri boş olmayan realm silmeyi engellemeye devam eder).

### P1-14 [Veri / HA & Yaşam Döngüsü] — Atomik Olmayan Brute-Force Sayacı, Tek-Düğüm ALTCHA Replay Önbelleği, 5s Worker Shutdown Kesilmesi ve İlk-Bağlantı Önbellek Bayatlaması

1. **Atomik Olmayan Brute-Force Sayacı:** [UserService.java:316-346](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L316-L346) (`recordFailedLogin`) `FOR UPDATE` almadan okuyup artırıp kaydeder; eşzamanlı brute-force istekleri sayaç artışlarını ezer ve `maxLoginFailures` üstünde denemeye izin verir. -> Atomik SQL `UPDATE users SET failed_login_attempts = CASE ... RETURNING *` kullanın.
2. **Tek-Düğüm ALTCHA Replay Önbelleği:** [AltchaService.java:56-58,224-231](../src/main/java/com/yigitucun/warden/attackprotection/application/AltchaService.java#L224-L231) (`replayCache`) yalnızca düğüm-yerel Caffeine önbelleğinde tutulur; `N` düğümlü kümede çözülmüş tek PoW `N-1` diğer düğümde (veya restart sonrası) yeniden oynatılabilir. -> V55 `oauth2_client_assertion_jtis` deseninde PostgreSQL `ON CONFLICT DO NOTHING` tablosuna taşıyın ve `DataRetentionService` içinde temizleyin.
3. **5s Worker Shutdown Join Timeout:** [PollingLifecycleWorker.java:21,83-99](../src/main/java/com/yigitucun/warden/PollingLifecycleWorker.java#L21) varsayılan `5s` join timeout kullanır; `DataRetentionWorker` (`30s`), `WebhookDeliveryWorker` (~`25s`) ve `BackChannelLogoutWorker` (~`13s`) süren işler bitmeden Spring `HikariDataSource`'u kapatır ve sonuç yazımları `HikariPool has been closed` ile düşer. -> `25s` join timeout ve `DataRetentionService`'e `BooleanSupplier shouldContinue` geçin.
4. **İlk-Bağlantı Önbellek Bayatlaması:** [PgCacheInvalidationListener.java:305,319-333](../src/main/java/com/yigitucun/warden/cache/infrastructure/PgCacheInvalidationListener.java#L305-L333) başlangıçta ilk `LISTEN` bağlantısı başarısız olduğunda HTTP trafiği önbellekleri doldurur; sonraki başarılı yeniden bağlanmada `hasConnectedBefore == false` kaldığından `invalidateAllLocal()` atlanır. -> `hadConnectFailure` bayrağı ekleyip `hasConnectedBefore || hadConnectFailure` durumunda tam yerel temizleme yapın.

### P1-15 [Veri / Sorgu Sınırları & N+1] — Sınırsız SCIM Grup Üyesi Çekimi, Sınırsız `LIKE` Taraması ve N+1 Döngüleri

- **Dosya & Sembol:**
  - [ScimGroupQueryRepository.java:79-145](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimGroupQueryRepository.java#L79-L145) (`findMembersForGroups`): `GET /scim/v2/Groups?count=100` isteğinde satır `LIMIT`'i olmadan tüm grup üyelerini belleğe yükler (`100 x 10.000 = 1M` nesne -> Native Image OOM riski). Ayrıca [ClientApiController.java:83](../src/main/java/com/yigitucun/warden/api/web/ClientApiController.java#L83), [GroupApiController.java:62](../src/main/java/com/yigitucun/warden/api/web/GroupApiController.java#L62), [RoleApiController.java:63](../src/main/java/com/yigitucun/warden/api/web/RoleApiController.java#L63), [PermissionApiController.java:57](../src/main/java/com/yigitucun/warden/api/web/PermissionApiController.java#L57), [ResourceServerApiController.java:66](../src/main/java/com/yigitucun/warden/api/web/ResourceServerApiController.java#L66) ve [ScimTokenApiController.java:80,187](../src/main/java/com/yigitucun/warden/api/web/ScimTokenApiController.java#L80) sayfasız/sınırsız liste döndürür.
  - [UserQueryRepository.java:198-211](../src/main/java/com/yigitucun/warden/user/infrastructure/UserQueryRepository.java#L198-L211) (`findUsernamesByBaseOrDashPrefix`): [FederatedIdentityService.java:471-481](../src/main/java/com/yigitucun/warden/idp/application/FederatedIdentityService.java#L471-L481) yalnızca 26 adayı (`base`, `base-1`..`base-25`) kontrol ederken standart btree'nin kullanamadığı sınırsız `LIKE` sorgusu çalıştırır. -> `WHERE realm_id = :realmId AND username IN (:candidates)` yapın.
  - **N+1 Döngüleri:** [RealmExportService.java:638-709](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmExportService.java#L638-L709) (`exportOrganizations` org başına 6+ sorgu ve tüm istemcileri yeniden yükleyerek `O(orgs * clients)` çalışır) ve [RoleApiController.java:154-169](../src/main/java/com/yigitucun/warden/api/web/RoleApiController.java#L154-L169) (`listPermissions` izin başına `countRolesWithPermission` çağırır). -> Toplu/`GROUP BY` sorgularıyla değiştirin.

### P1-16 [Veri / Yapılandırma Sapması] — `compose.yaml` Docker Secret Kırılması ve `.env.local`'de Sessizce Düşen 7 `WARDEN_*` Değişkeni

| Env Var / Property | `.env.example` | `application.yaml` | `compose.yaml` | Java Binding & Default | Sapma / Çalışma Zamanı Etkisi |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WARDEN_SECURITY_MASTER_KEY` / `WARDEN_SECURITY_MASTER_KEY_FILE` | İkisi de belgeli; yalnızca biri verilmeli (`:21-26`) | İkisi de eşlenmiş (`:91-92`) | `WARDEN_SECURITY_MASTER_KEY:?...` zorunlu (`:33`); `*_FILE` yok | `KeyEncryptionService.java:72-73,436-438` (ikisi birden verilirse hata) | **P0/Kritik:** Docker secret (`*_FILE`) kullanan dağıtımlarda `docker compose up` hata verir. |
| `WARDEN_DB_PASSWORD` | **Eksik** (yalnızca `POSTGRES_PASSWORD`) | `${WARDEN_DB_PASSWORD:}` (`:18`) | `POSTGRES_PASSWORD`'dan bağlanıyor (`:32`) | `spring.datasource.password` | **P1:** `.env.example`'dan kopyalanan standalone JAR/Native kurulumları boş şifreyle bağlanmayı dener. |
| `WARDEN_WEBHOOKS_BATCH_SIZE` | `# ...=10` (`:116`) | **Eksik** (`:108-112`) | Listede yok (`env_file`) | `WebhookProperties.java:12` (`10`) | **P1:** `.env.local` (`.properties`) içinde sessizce yok sayılır. |
| `WARDEN_WEBHOOKS_MAX_CONCURRENCY` | `# ...=8` (`:117`) | **Eksik** (`:108-112`) | Listede yok | `WebhookProperties.java:13` (`8`) | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_OIDC_BACKCHANNEL_LOGOUT_BATCH_SIZE` | `# ...=10` (`:125`) | **Eksik** (`:114-121`) | Listede yok | `BackChannelLogoutProperties.java:14` (`10`) | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_OIDC_BACKCHANNEL_LOGOUT_MAX_CONCURRENCY` | `# ...=8` (`:126`) | **Eksik** (`:114-121`) | Listede yok | `BackChannelLogoutProperties.java:15` (`8`) | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_RATE_LIMIT_ADMIN_API_CAPACITY` | `# ...=120` (`:101`) | **Eksik** (`:140-154`) | Listede yok | `WardenRateLimitProperties.java:14,25` (`120`) | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_RATE_LIMIT_ADMIN_API_WINDOW` | `# ...=60s` (`:102`) | **Eksik** (`:140-154`) | Listede yok | `WardenRateLimitProperties.java:15,25` (`60s`) | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_IDP_ALLOW_INSECURE_TARGETS` | `# ...=false` (`:132`) | **Eksik** | Listede yok | `@Value` in `IdentityProviderService.java:81`, `HttpExternalOAuthClient.java:88` | **P1:** `.env.local` içinde sessizce yok sayılır. |
| `WARDEN_DB_URL` / `WARDEN_DB_USERNAME` | Belgeli (`:9-10`) | Eşlenmiş (`:16-17`) | `POSTGRES_*` ile eziliyor (`:30-31`) | `spring.datasource.url`/`.username` | **P2:** `.env` içindeki özel harici DB URL'si `compose.yaml` altında yok sayılır. |
| `SPRING_PROFILES_ACTIVE=prod` | `# ...=prod` (`:148`) | `application-prod.yaml` yok | Listede yok | Spring Boot profiles | **P2:** Zararsız dokümantasyon sapması. |

- **Minimal Düzeltme:** [compose.yaml:33](../compose.yaml#L33) satırını `WARDEN_SECURITY_MASTER_KEY: ${WARDEN_SECURITY_MASTER_KEY:-}` ve `WARDEN_SECURITY_MASTER_KEY_FILE: ${WARDEN_SECURITY_MASTER_KEY_FILE:-}` olarak değiştirip doğrulamayı `KeyEncryptionService`'e bırakın; 7 değişkeni [application.yaml](../src/main/resources/application.yaml#L108-L154) içine `${...}` yer tutucusuyla ekleyin; [.env.example](../.env.example#L9-L132) dosyasına `WARDEN_DB_PASSWORD` ekleyin.

---

## 4. P2 — Optional Hygiene

1. **Yönetici Şifre Sıfırlaması Aktif Oturumları İptal Etmiyor [Güvenlik]:** [AdminUserSecurityController.java:359-362](../src/main/java/com/yigitucun/warden/admin/web/AdminUserSecurityController.java#L359-L362) ve [UserApiController.java:341-356](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L341-L356) yalnızca `trustedDeviceService.revokeAllDevices` çağırır; `userSessionService.revokeAllUserSessions` çağırmadığından saldırganın mevcut oturumu ve OAuth2 refresh token'ı canlı kalır. -> Her iki metotta `revokeAllUserSessions` çağırın.
2. **OAuth2 Zincirindeki `MfaEnforcementFilter`'da `AdminAccessService` Eksik [Güvenlik]:** [AuthorizationServerConfiguration.java:455-456](../src/main/java/com/yigitucun/warden/oauth2/infrastructure/AuthorizationServerConfiguration.java#L455-L456) 5-argümanlı kurucuyu kullanır ([SecurityConfiguration.java:326](../src/main/java/com/yigitucun/warden/security/infrastructure/SecurityConfiguration.java#L326) 6-argümanlı). `master` realm `MfaPolicy.ADMINS_ONLY` iken delegated adminler `/admin/**` ve `/account/**`'ta MFA'ya zorlanır ama `/realms/master/oauth2/authorize` akışında zorlanmaz. -> `AdminAccessService` enjekte edin.
3. **`AdminUserSecurityController.revokeUserSession` Sahiplik Kontrolünden Önce Commit Ediyor [Güvenlik]:** [AdminUserSecurityController.java:91-95](../src/main/java/com/yigitucun/warden/admin/web/AdminUserSecurityController.java#L91-L95) önce kendi `@Transactional`'ında commit eden `revokeSession(realm.id(), sessionId)` çağırıp sonra `userId` eşleşmesini kontrol ederek 404 fırlatır; başka bir kullanıcının oturumu denetim kaydı bırakmadan iptal edilir. -> [UserSessionApiController.java:70](../src/main/java/com/yigitucun/warden/api/web/UserSessionApiController.java#L70) gibi `revokeUserSession(realm.id(), existing.id(), sessionId)` kullanın.
4. **Org Üyelik Reddi `Status.AUTHENTICATED` Döndürerek Yanlış Audit ve Güvenilen Cihaz Çerezi Üretiyor [Güvenlik]:** [LoginCompletionService.java:678-683](../src/main/java/com/yigitucun/warden/security/application/LoginCompletionService.java#L678-L683), [MfaLoginController.java:579-613](../src/main/java/com/yigitucun/warden/security/web/MfaLoginController.java#L579-L613), [PasswordlessLoginController.java:366-384](../src/main/java/com/yigitucun/warden/passwordless/web/PasswordlessLoginController.java#L366-L384). -> Ayrı `LoginCompletionResult.Status.DENIED` ekleyin ve reddedilen girişlerde güvenilen cihaz çerezi / `LOGIN_SUCCESS` kaydı üretmeyin.
5. **Org-SCIM `409 uniqueness` Hatalarında Çapraz-Org Varlık Sızıntısı [Güvenlik]:** [ScimUserService.java:169-174](../src/main/java/com/yigitucun/warden/scim/application/ScimUserService.java#L169-L174), [UserService.java:119-126](../src/main/java/com/yigitucun/warden/user/application/UserService.java#L119-L126), [GroupService.java:149-155](../src/main/java/com/yigitucun/warden/group/application/GroupService.java#L149-L155) hangi alanın çakıştığını açık mesajla döner. -> Genel `409` mesajı döndürün.
6. **`SecurityEventRecorder.recordOrBumpAlert` Eşzamanlı Çift `OPEN` Alarm Yarışı [Veri/HA]:** [SecurityEventRecorder.java:98-137](../src/main/java/com/yigitucun/warden/attackprotection/application/SecurityEventRecorder.java#L98-L137) -> `WHERE status = 'OPEN'` kısmi tekil indeks + atomik `INSERT ... ON CONFLICT DO UPDATE`.
7. **`WardenRuntimeHints` Doğrudan Caffeine `SSSMSW` Eksikliği & DTO İpucu Hijyeni [Native/AOT]:** [WardenRuntimeHints.java:318-329,382-502](../src/main/java/com/yigitucun/warden/aot/WardenRuntimeHints.java#L318-L329) içinde mevcut yansıma tiplerinin hiçbiri bayat/silinmiş değil; ancak `RealmService`, `OAuth2ClientCache` ve `JwkKeyService` tarafından kullanılan `com.github.benmanes.caffeine.cache.SSSMSW` yalnızca harici reachability metadata'sına yaslanıyor. -> `SSSMSW`'yi açıkça kaydedin ve manuel REST DTO listesini yalnızca AOT'un otomatik çözemediği (`ResponseEntity<?>`, manuel `JsonMapper`, `RealmConfigDocument`, `WebAuthn4J`, session tipleri) ile standartlaştırın.
8. **`KeyApiController.rotate` RSA-2048 Üretimi Boyunca DB Bağlantısı Tutuyor [Veri/Performans]:** [KeyApiController.java:70-89](../src/main/java/com/yigitucun/warden/api/web/KeyApiController.java#L70-L89) üzerindeki `@Transactional`, `JwkKeyService.rotateKey`'in TX dışı anahtar üretim izolasyonunu bozar. -> Controller'dan `@Transactional`'ı kaldırın.
9. **`RealmQueryRepository.search` V43 Sonrası 14 `realms` Sütununu Atlıyor [Veri]:** [RealmQueryRepository.java:29-97](../src/main/java/com/yigitucun/warden/realm/infrastructure/RealmQueryRepository.java#L29-L97) eski kurucuyla varsayılan değer dolduruyor. -> Kısmi `Realm` yerine `RealmSearchSummary(id, name, displayName, enabled)` projeksiyonu döndürün.
10. **6 Gereksiz İndeks & Kapatılmayan `EmailTemplateService.asyncExecutor` [Veri/Kaynak]:** PK/UNIQUE önekleriyle çakışan 6 indeks (`idx_user_sessions_session_id` `V12:17`, `idx_oauth2_resource_servers_realm_id` `V33:27`, `idx_organizations_realm_id` `V39:31`, `idx_permissions_realm_id` `V48:15`, `idx_role_permissions_realm_role` `V48:27`, `idx_scim_tokens_realm_id` `V56:31`) temizlik migrasyonunda kaldırılabilir; [EmailTemplateService.java:82](../src/main/java/com/yigitucun/warden/email/application/EmailTemplateService.java#L82) için `@PreDestroy` `shutdown()` / `awaitTermination` ekleyin.
11. **Modül Adlandırma/Çoğaltma ve Eksik Audit IP/UA [Mimari]:** `token` paketi OAuth2 değil yalnızca aksiyon linki (`UserActionToken`), `wellknown` ise OIDC değil yalnızca mobil App Links içeriyor; 3 HTTP e-posta taşıyıcısı (`ResendEmailTransport`, `SendGridEmailTransport`, `MailgunEmailTransport`) aynı `RestClient`/hata temizleme kodunu kopyalıyor; [AdminRoleController.java:194](../src/main/java/com/yigitucun/warden/admin/web/AdminRoleController.java#L194) (`updateDescription`) `auditLogService.recordForActor` çağrısında `request` yerine `null` geçerek IP ve User-Agent bilgisini düşürüyor.

---

## 5. Top 8 Prioritized Action Plan

| Priority | Track | File(s) | Effort (S/M/L) | Concrete Impact |
| :--- | :--- | :--- | :---: | :--- |
| **1 (P0)** | Security | [PinnedAddressSslSocketFactory.java](../src/main/java/com/yigitucun/warden/outbound/PinnedAddressSslSocketFactory.java#L46-L54) | **S** | Tüm giden HTTPS istemcilerinde (Webhook, Harici IdP, BCL, istemci JWKS) DNS-rebinding SSRF IP sabitleme atlatmasını kapatır. |
| **2 (P0)** | Security + Architecture | [AdminUserController.java](../src/main/java/com/yigitucun/warden/admin/web/AdminUserController.java#L422-L454), [UserApiController.java](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L324-L345), [UserSessionService.java](../src/main/java/com/yigitucun/warden/session/application/UserSessionService.java#L180-L198), [BulkUserImportService.java](../src/main/java/com/yigitucun/warden/userimport/application/BulkUserImportService.java#L297-L299) | **M** | Silinen kullanıcı/Super Admin oturumlarının ve OAuth2 token'larının canlı kalmasını engeller; tüm yüzeylerde (`admin`, `api`, `scim`, `userimport`) silme/askıya alma/şifre sıfırlama iptalini tek `UserLifecycleService`'te birleştirir. |
| **3 (P0)** | Security / Multi-Tenant | [ScimUserService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimUserService.java#L205-L415), [ScimGroupService.java](../src/main/java/com/yigitucun/warden/scim/application/ScimGroupService.java#L181-L290), [PasswordRecoveryService.java](../src/main/java/com/yigitucun/warden/recovery/application/PasswordRecoveryService.java#L148-L162), [PasswordlessAuthService.java](../src/main/java/com/yigitucun/warden/passwordless/application/PasswordlessAuthService.java#L240-L260) | **M** | Org-kapsamlı SCIM belirteciyle çoklu-org kullanıcıların çapraz-org hesap ele geçirmesini, küresel kilitlenmesini, Org-B oturum silinmesini ve paylaşılan grup ele geçirilmesini kapatır. |
| **4 (P0)** | Data / Concurrency | [OrganizationDomainService.java](../src/main/java/com/yigitucun/warden/organization/application/OrganizationDomainService.java#L142-L175), [WebhookApiController.java](../src/main/java/com/yigitucun/warden/api/web/WebhookApiController.java#L79-L114), [ClientApiController.java](../src/main/java/com/yigitucun/warden/api/web/ClientApiController.java#L89-L177), [OAuth2ClientService.java](../src/main/java/com/yigitucun/warden/client/application/OAuth2ClientService.java#L452-L488), [IdentityProviderService.java](../src/main/java/com/yigitucun/warden/idp/application/IdentityProviderService.java#L456-L484), [UserApiController.java](../src/main/java/com/yigitucun/warden/api/web/UserApiController.java#L125-L147) | **M** | Açık `@Transactional` içindeki bloklayıcı DNS ve Argon2id işlemlerini TX dışına alarak 20 bağlantılık HikariCP havuz tıkanmasını ortadan kaldırır. |
| **5 (P0 + P1)** | Data / Schema & HA | Yeni Flyway `V57__*.sql`, [BootstrapAdminRunner.java](../src/main/java/com/yigitucun/warden/BootstrapAdminRunner.java#L52-L100), [RealmStartupImportRunner.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmStartupImportRunner.java#L58-L103), [JwkKeyService.java](../src/main/java/com/yigitucun/warden/jwk/application/JwkKeyService.java#L170-L220), [WebhookDeliveryRepository.java](../src/main/java/com/yigitucun/warden/webhook/infrastructure/WebhookDeliveryRepository.java#L144-L189), [BackChannelLogoutDeliveryRepository.java](../src/main/java/com/yigitucun/warden/oauth2/infrastructure/BackChannelLogoutDeliveryRepository.java#L202-L286) | **M** | Tek bir HA+Şema paketinde SCIM `VARCHAR(100)` giriş 500 çökmesini, çoklu düğüm açılış/JWK yarışlarını, outbox lease ezilmesini, sıcak OAuth2/SCIM/FK indeks eksiklerini ve realm silme engelini giderir. |
| **6 (P1)** | Security | [LoginCompletionService.java](../src/main/java/com/yigitucun/warden/security/application/LoginCompletionService.java#L360-L375), [MfaLoginController.java](../src/main/java/com/yigitucun/warden/security/web/MfaLoginController.java#L211-L235), [PasswordlessLoginController.java](../src/main/java/com/yigitucun/warden/passwordless/web/PasswordlessLoginController.java#L144-L390), [AdminAccessService.java](../src/main/java/com/yigitucun/warden/security/application/AdminAccessService.java#L58-L64), [RealmImportService.java](../src/main/java/com/yigitucun/warden/realmconfig/application/RealmImportService.java#L964-L966) | **M** | Aynı-faktör MFA atlatmasını, passwordless SSO-only atlatmasını, bayat Super Admin oturum yetkisini ve delegated admin import ile realm durum değişikliğini kapatır. |
| **7 (P1)** | Security + Config | [ScimSecurityConfiguration.java](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimSecurityConfiguration.java#L27-L74), [IpBlockEnforcementFilter.java](../src/main/java/com/yigitucun/warden/attackprotection/web/IpBlockEnforcementFilter.java#L475-L488), [RateLimitingFilter.java](../src/main/java/com/yigitucun/warden/ratelimit/web/RateLimitingFilter.java#L145), [RealmSmtpService.java](../src/main/java/com/yigitucun/warden/email/application/RealmSmtpService.java#L258-L264), [compose.yaml](../compose.yaml#L33), [application.yaml](../src/main/resources/application.yaml#L108-L154), [.env.example](../.env.example#L9-L132) | **S** | SCIM/passwordless/HRD/WebAuthn MFA üzerindeki hız-sınırı ve IP-engel kör noktalarını, özel SMTP SSRF riskini, Docker secret başlangıç kırılmasını ve `.env.local` sessiz yapılandırma kaybını giderir. |
| **8 (P1)** | Architecture | [WaitlistService.java](../src/main/java/com/yigitucun/warden/accesscontrol/application/WaitlistService.java#L16-L17), [WardenErrorController.java](../src/main/java/com/yigitucun/warden/web/WardenErrorController.java#L77-L80), [AuthenticationAuditListener.java](../src/main/java/com/yigitucun/warden/audit/application/AuthenticationAuditListener.java#L5-L14), [UserSessionService.java](../src/main/java/com/yigitucun/warden/session/application/UserSessionService.java#L288-L316), [BrokerLoginController.java](../src/main/java/com/yigitucun/warden/idp/web/BrokerLoginController.java#L13-L43), [PasskeyService.java](../src/main/java/com/yigitucun/warden/passkey/application/PasskeyService.java#L634), [WardenArchitectureTest.java](../src/test/java/com/yigitucun/warden/architecture/WardenArchitectureTest.java#L53-L207) | **L** | 10 adımlı planla 69 döngü kenarının tamamını sıfırlar (ilk 5 adım tek başına 9 modülü kurtarıp kenarları 69->29'a düşürür), `PasskeyService` son-faktör hatasını düzeltir ve ArchUnit korumasını `..infrastructure..` / `RegisteredClientRepository` ihlallerini yakalayacak şekilde sıkılaştırır. |

---

## Ek: `SecurityFilterChain` Envanteri ve Doğrulanmış Temiz Kontroller

*(Not: `RealmContextFilter`, Spring Security öncesinde `@Order(Ordered.HIGHEST_PRECEDENCE + 10)` seviyesinde çalışır. `RateLimitingFilter` ve `IpBlockEnforcementFilter` otomatik servlet kaydını kapattığından yalnızca açıkça eklendikleri zincirlerde yürütülür.)*

| `@Order` | Bean & Dosya | Security Matcher | Session | CSRF | Temel Yetkilendirme & Filtreler |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `HIGHEST_PRECEDENCE` | `authorizationServerSecurityFilterChain`<br>[AuthorizationServerConfiguration.java:193](../src/main/java/com/yigitucun/warden/oauth2/infrastructure/AuthorizationServerConfiguration.java#L193) | `And(Or(/realms/{realm}/oauth2/**, /realms/{realm}/.well-known/**, /.well-known/oauth-authorization-server/realms/{realm}, /realms/{realm}/userinfo, /realms/{realm}/connect/**), SAS endpointsMatcher, Negated(/realms/{realm}/oauth2/device_verification))` | Stateful | SAS default (POST protokol uç noktalarında kapalı, etkileşimli uç noktalarda açık) | `RateLimitingFilter`, `IpBlockEnforcementFilter`, `RealmPrincipalEnforcementFilter`, `UserSessionRevocationFilter`, `MfaEnforcementFilter` (**`AdminAccessService` eksik — P2-2**), `OidcAuthorizeRequestFilter`, `RealmConsentRedirectFilter`, `OrganizationAuthorizationContextFilter`, `NonVerifiableCallbackConfirmationFilter`. `/userinfo` JWT resource server. |
| `HIGHEST_PRECEDENCE + 1` | `staticResourcesSecurityFilterChain`<br>[SecurityConfiguration.java:82](../src/main/java/com/yigitucun/warden/security/infrastructure/SecurityConfiguration.java#L82) | `/css/**`, `/js/**`, `/fonts/**`, `/images/**`, `/favicon.svg` | `STATELESS` | Kapalı | `anyRequest().permitAll()`. |
| `HIGHEST_PRECEDENCE + 2` | `adminApiSecurityFilterChain`<br>[AdminApiSecurityConfiguration.java:52](../src/main/java/com/yigitucun/warden/api/security/AdminApiSecurityConfiguration.java#L52) | `/api/v1/**` | `STATELESS` (`NullSecurityContextRepository`) | Kapalı | `RateLimitingFilter`, `IpBlockEnforcementFilter`. `AdminApiJwtDecoder` (`aud=warden-admin-api`, `grant_type=client_credentials`, `client_id==sub`, etkin istemci). Master-only: `GET/HEAD/POST /api/v1/realms`, `DELETE /api/v1/realms/{realm}`, `/delegated-admins/**`; `SCOPE_warden:admin:read` / `write`; `anyRequest().denyAll()`. |
| `HIGHEST_PRECEDENCE + 3` | `openApiDocsSecurityFilterChain`<br>[AdminApiSecurityConfiguration.java:139](../src/main/java/com/yigitucun/warden/api/security/AdminApiSecurityConfiguration.java#L139) | `/v3/api-docs`, `/v3/api-docs/**` | `STATELESS` | Kapalı | `permitAll()`. Varsayılan olarak kapalı (`springdoc.api-docs.enabled=false`). |
| `HIGHEST_PRECEDENCE + 4` | `swaggerUiSecurityFilterChain`<br>[AdminApiSecurityConfiguration.java:160](../src/main/java/com/yigitucun/warden/api/security/AdminApiSecurityConfiguration.java#L160) | `/swagger-ui.html`, `/swagger-ui/**` | `STATELESS` | Kapalı | `permitAll()`. Varsayılan olarak kapalı (`springdoc.swagger-ui.enabled=false`). |
| `HIGHEST_PRECEDENCE + 5` | `wellKnownAppLinksSecurityFilterChain`<br>[SecurityConfiguration.java:163](../src/main/java/com/yigitucun/warden/security/infrastructure/SecurityConfiguration.java#L163) | `/.well-known/apple-app-site-association`, `/.well-known/assetlinks.json` | `STATELESS` | Kapalı | `permitAll()`. |
| `HIGHEST_PRECEDENCE + 6` | `scimSecurityFilterChain`<br>[ScimSecurityConfiguration.java:27](../src/main/java/com/yigitucun/warden/scim/infrastructure/ScimSecurityConfiguration.java#L27) | `/realms/{realm}/scim/v2`, `/realms/{realm}/scim/v2/**` | `STATELESS` (`NullSecurityContextRepository`) | Kapalı | `ScimBearerTokenAuthenticationFilter`; `anyRequest().authenticated()`. **`RateLimitingFilter` ve `IpBlockEnforcementFilter` eksik (P1-5)**. |
| En düşük (Default) | `securityFilterChain`<br>[SecurityConfiguration.java:177](../src/main/java/com/yigitucun/warden/security/infrastructure/SecurityConfiguration.java#L177) | Catch-all (`/**`) | Stateful (`changeSessionId`) | Açık | `RateLimitingFilter`, `IpBlockEnforcementFilter`, `ClientConnectionLoginFilter`, `TurnstileLoginFilter`, `DeviceVerificationRealmPrincipalFilter`, `UserSessionRevocationFilter`, `MfaEnforcementFilter` (`AdminAccessService` ile). `/admin/**` -> `AdminAccessService.authorizeAdminRequest`; `/realms/{realm}/account/**` ve consent/callback/device_verification -> `matchesCurrentRealm`; `anyRequest().authenticated()`. |

### Doğrulanmış Temiz Kontroller
- **Zarf Şifreleme (`v2:`) & AAD Bağlamı:** 14 `EncryptionContext` amacının tamamında (`AttackProtectionSettingsService`, `RealmSmtpService`, `IdentityProviderService`, `JwkKeyService`, `TotpMfaService`, `WebhookService`/`WebhookDeliveryService`, `WardenOAuth2AuthorizationService`, `MasterKeyReencryptionService`) şifreli alanlar `realmId` + amaç (ve TOTP, IdP, Webhook için varlık ID'si) ile bağlanmıştır; şifresiz fallback veya çapraz-realm ciphertext takası tespit edilmemiştir.
- **Gizli Bilgi & Metadata Hijyeni:** Loglarda, hata sayfalarında, audit detaylarında, export'larda ve JTE şablonlarında düz metin şifre, hash, signing secret veya özel anahtar sızıntısı yoktur. `REALM_VIEWER` mutasyon yöntemlerinden, `/export`, `/scim` ve `privateMetadata` (`metadata` ve `raw-json` sekmelerinde) erişiminden engellenir.
- **Audit Log Kaskat Güvenliği:** `audit_logs.realm_id` `ON DELETE SET NULL` ([V10__create_audit_logs.sql:12](../src/main/resources/db/migration/V10__create_audit_logs.sql#L12)) kullandığından realm silmek denetim geçmişini yok etmez.
- **Çekirdek Çoklu Realm İzolasyonu & CSRF:** OAuth2 istemci/consent/authorization, davetler, passkey, webhook, forward auth, HRD ve Admin API rotalarında `realm_id` kapsamı ve çerez kimlikli etkileşimli zincirlerde CSRF zorunluluğu doğrulanmıştır.
