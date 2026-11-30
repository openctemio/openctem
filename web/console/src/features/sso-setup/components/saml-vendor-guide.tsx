'use client'

/**
 * What to do at the identity provider for SAML, per provider: where to create
 * the application, which of our addresses to give it, and the claims the
 * sign-in needs (a persistent Name ID that never changes for the person, and
 * the e-mail address). The values to type are copy fields.
 */

import { useTranslation } from '@/context/i18n-provider'
import { CopyableValue } from '@console/features/sso/components/copyable-value'
import type { SamlVendor } from '../lib/sso-setup'

type Translate = ReturnType<typeof useTranslation>['t']

/** The provider's name in a sentence. */
export function samlVendorName(vendor: SamlVendor, t: Translate): string {
  switch (vendor) {
    case 'entra':
      return t('admin.ssoSetup.method.entra', 'Microsoft Entra ID')
    case 'okta':
      return t('admin.ssoSetup.method.okta', 'Okta')
    case 'google':
      return t('admin.ssoSetup.method.google', 'Google Workspace')
    default:
      return t('admin.ssoSetup.vendor.other', 'your identity provider')
  }
}

/** Whether the provider takes our metadata file (the others are typed in from the copy fields). */
export function vendorUploadsMetadata(vendor: SamlVendor): boolean {
  return vendor === 'entra' || vendor === 'saml'
}

/** The registration instructions of step 2 (after the addresses). */
export function SamlVendorGuide({ vendor }: { vendor: SamlVendor }) {
  const { t } = useTranslation()
  const item = 'space-y-2'
  return (
    <ol className="list-decimal space-y-3 ps-5 text-body" data-testid={`saml-guide-${vendor}`}>
      {vendor === 'entra' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.entra.create',
              'In the Microsoft Entra admin center, open Enterprise applications › New application › Create your own application, and choose an application that is not in the gallery.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.entra.upload',
              'In the new application, open Single sign-on › SAML › Upload metadata file. Choose the file you downloaded and save.'
            )}
          </li>
          <li className={item}>
            <p>
              {t(
                'admin.ssoSetup.entra.claims',
                'Attributes & Claims: set Unique User Identifier (Name ID) to user.objectid with the format Persistent. Keep the emailaddress and name claims.'
              )}
            </p>
            <CopyableValue
              label={t('admin.ssoSetup.claim.nameIdSource', 'Name ID source attribute')}
              value="user.objectid"
            />
          </li>
          <li>
            {t(
              'admin.ssoSetup.entra.assign',
              'Users and groups: assign the people and groups who may sign in.'
            )}
          </li>
        </>
      )}
      {vendor === 'okta' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.okta.create',
              'In the Okta Admin Console, open Applications › Create App Integration › SAML 2.0, and name the app.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.okta.addresses',
              'Single sign-on URL: the ACS URL above. Audience URI (SP Entity ID): the entity ID above.'
            )}
          </li>
          <li className={item}>
            <p>
              {t(
                'admin.ssoSetup.okta.nameId',
                'Name ID format: Persistent. Application username: Custom, with the Okta user ID, which never changes.'
              )}
            </p>
            <CopyableValue
              label={t('admin.ssoSetup.claim.applicationUsername', 'Application username')}
              value={'user.getInternalProperty("id")'}
            />
          </li>
          <li className={item}>
            <p>
              {t(
                'admin.ssoSetup.okta.email',
                'Attribute statements: add email with the value user.email.'
              )}
            </p>
            <CopyableValue
              label={t('admin.ssoSetup.claim.email', 'email attribute value')}
              value="user.email"
            />
          </li>
          <li>
            {t(
              'admin.ssoSetup.okta.assign',
              'Assignments: assign the people and groups who may sign in.'
            )}
          </li>
        </>
      )}
      {vendor === 'google' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.google.create',
              'In the Google Admin console, open Apps › Web and mobile apps › Add app › Add custom SAML app, and name the app.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.google.download',
              'On the Google identity provider details page, choose Download metadata and keep the file for the next step.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.google.addresses',
              'Service provider details: the ACS URL and the entity ID above. Name ID format: PERSISTENT. Name ID: Basic Information › Primary email.'
            )}
          </li>
          <li>
            {t('admin.ssoSetup.google.email', 'Attribute mapping: map Primary email to email.')}
          </li>
          <li>
            {t(
              'admin.ssoSetup.google.assign',
              'User access: turn the app on for the people and groups who may sign in.'
            )}
          </li>
        </>
      )}
      {vendor === 'saml' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.other.create',
              'At your identity provider, create a SAML 2.0 application. Upload the metadata file, or enter the entity ID and the ACS URL above.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.other.claims',
              'Send a persistent Name ID that never changes for the person (not the email address), and the email address in an email attribute.'
            )}
          </li>
          <li>
            {t('admin.ssoSetup.other.assign', 'Assign the people and groups who may sign in.')}
          </li>
        </>
      )}
    </ol>
  )
}

/** Step 3's title and where the provider shows its metadata. */
export function metadataStepText(
  vendor: SamlVendor,
  t: Translate
): { title: string; hint: string } {
  switch (vendor) {
    case 'entra':
      return {
        title: t('admin.ssoSetup.idp.entra.title', "Paste Entra's federation metadata URL"),
        hint: t(
          'admin.ssoSetup.idp.entra.hint',
          'In the Entra application: Single sign-on › SAML Certificates › App Federation Metadata Url. Importing fills in every field below.'
        ),
      }
    case 'okta':
      return {
        title: t('admin.ssoSetup.idp.okta.title', "Paste Okta's metadata URL"),
        hint: t(
          'admin.ssoSetup.idp.okta.hint',
          'In the Okta app: Sign On › Metadata URL. Importing fills in every field below.'
        ),
      }
    case 'google':
      return {
        title: t('admin.ssoSetup.idp.google.title', "Upload Google's metadata file"),
        hint: t(
          'admin.ssoSetup.idp.google.hint',
          'The file from Download metadata in the previous step. Uploading it fills in every field below.'
        ),
      }
    default:
      return {
        title: t('admin.ssoSetup.idp.other.title', "Import the identity provider's metadata"),
        hint: t(
          'admin.ssoSetup.idp.other.hint',
          'Its federation metadata URL or its metadata file. Importing fills in every field below.'
        ),
      }
  }
}
