# How to set up your organization's sign-in with Microsoft or Google

This page is for the owner or an administrator of an organization. It connects
your company's Microsoft Entra directory or Google Workspace, so that your
people sign in with their work accounts.

If you run the whole installation, see [configure-entraid.md](configure-entraid.md)
for the platform settings.

## Before you start

- The platform administrator must allow owners to set up sign-in (platform
  console, Settings, Sign-in). If this is off, you can read the settings but not
  change them.
- The installation must use a public `https` address.
- You need someone who can create an app in your Microsoft directory or Google
  organization. That can be you or your IT administrator.
- The owner needs an authenticator app. You can set one up while turning the
  connection on.

Who can do what: an owner or an administrator prepares and tests. Only an owner
turns the connection on or removes it.

## Ask your IT administrator

Open Settings, Sign-in, and choose Microsoft or Google Workspace. The page shows
your **return address** and a ready message with all the steps below. Copy the
message and send it to whoever runs your directory. When they answer, paste the
answer into the box: it fills the fields for you.

Never send the client secret by mail or chat. Share it through your company's
password manager, or let the administrator type it in while sitting with you.

## Microsoft Entra

1. In the Entra or Azure portal, open **App registrations** and choose
   **New registration**.
   - Name: any name your people will recognize.
   - Supported account types: **Single tenant only**.
   - Redirect URI: choose **Web** and paste your return address exactly.
2. Open **Token configuration**, choose **Add optional claim**, choose **ID**,
   and tick `email`, `auth_time` and `xms_edov`. Without `xms_edov` nobody can
   sign in. If `xms_edov` is not in the list, open **Manifest** and set this in
   `optionalClaims`, then save:

   ```json
   "idToken": [{"name":"email","essential":false},{"name":"auth_time","essential":false},{"name":"xms_edov","essential":false}]
   ```

3. Open **API permissions** and add the Microsoft Graph delegated permissions
   `email`, `openid` and `profile`. Keep `User.Read`. Add nothing else. If your
   company does not let people consent for themselves, choose
   **Grant admin consent**.
4. Open **Certificates & secrets** and choose **New client secret**. Copy the
   **Value** column at once (not the Secret ID). Microsoft shows it only once.
   Note the expiry date.
5. From the **Overview** page you need the **Directory (tenant) ID** and the
   **Application (client) ID**.

## Google Workspace

1. In Google Cloud, open **Clients** (`console.cloud.google.com/auth/clients`)
   and choose a project that belongs to your company's Google organization. If
   Google asks for first details, set **Audience** to **Internal**, so only
   people of your company can sign in.
2. Choose **Create client**, type **Web application**, and paste your return
   address exactly into **Authorized redirect URIs**. Add no scope other than
   `openid`, `email` and `profile`.
3. Copy the **Client secret** at once. Google shows it in full only once.

Google may need from 5 minutes to a few hours to apply the change.

Your company's domain is not typed by hand. It is taken from the account that
passes the test. A personal Google account fails the test.

## Test

Enter the IDs and the secret, then choose to test. A small window opens: sign in
with your own work account. The test signs nobody in and changes nothing.

If the test fails, the page says why. A secret made a moment ago can be refused
for about a minute: wait and test again.

Saving a change, even one that changes nothing, means you test again. A test is
valid for 7 days. A setup nobody changes for 30 days is deleted.

## Turn it on

An owner reviews the tested setup and turns it on with a code from their
authenticator app. An owner without one sets it up in the same window and keeps
the recovery codes it shows.

If you are the only owner and you sign in with the connection you are replacing,
test with your own account first.

## Change, replace or remove

- To replace the secret or move to another directory, prepare a new setup, test
  it and turn it on. The connection that is on keeps working until then.
- To remove the connection, an owner chooses to disconnect it and confirms with
  a code. The page shows who is affected before you confirm.

## If something goes wrong

- Nobody can sign in with Microsoft: check that `xms_edov` is in the token
  configuration.
- The return address is not accepted: it must match exactly, including `https`
  and no extra slash.
- The secret expired: prepare a new setup with a new secret. If nobody can sign
  in any more, ask your platform administrator.
