'use client'

/**
 * What to do at the identity provider for SAML, per provider, in at most
 * three short lines: where to create the application, which values to give
 * it, and the sign-in claims it must send (a persistent name identifier that
 * never changes for the person, and the e-mail address). The values to copy
 * are the two copy fields above the guide.
 */

import { useTranslation } from '@/context/i18n-provider'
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

/** The provider's own words for the two values to copy (the technical names are captions). */
export function samlValueLabels(
  vendor: SamlVendor,
  t: Translate
): { identifier: string; reply: string } {
  switch (vendor) {
    case 'okta':
      return {
        identifier: t('admin.ssoSetup.value.okta.identifier', 'Audience URI'),
        reply: t('admin.ssoSetup.value.okta.reply', 'Single sign-on URL'),
      }
    default:
      return {
        identifier: t('admin.ssoSetup.value.identifier', 'Identifier'),
        reply: t('admin.ssoSetup.value.reply', 'Reply URL'),
      }
  }
}

/** Whether the provider takes our metadata file (the others are typed in from the copy fields). */
export function vendorUploadsMetadata(vendor: SamlVendor): boolean {
  return vendor === 'entra' || vendor === 'saml'
}

/** The registration lines of step 1 (after the two values). */
export function SamlVendorGuide({ vendor }: { vendor: SamlVendor }) {
  const { t } = useTranslation()
  return (
    <ol className="list-decimal space-y-2 ps-5 text-body" data-testid={`saml-guide-${vendor}`}>
      {vendor === 'entra' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.entra.line1',
              'In Entra: Enterprise applications, New application, Create your own. Open Single sign-on, SAML, then Upload metadata file.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.entra.line2',
              'Attributes & Claims: set the unique user identifier to user.objectid with format Persistent.'
            )}
          </li>
          <li>{t('admin.ssoSetup.entra.line3', 'Users and groups: assign who may sign in.')}</li>
        </>
      )}
      {vendor === 'okta' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.okta.line1',
              'In Okta: Applications, Create App Integration, SAML 2.0. Enter the two values above.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.okta.line2',
              'Set the name identifier to Persistent and add the attribute email with the value user.email.'
            )}
          </li>
          <li>{t('admin.ssoSetup.okta.line3', 'Assignments: assign who may sign in.')}</li>
        </>
      )}
      {vendor === 'google' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.google.line1',
              'In Google Admin: Apps, Web and mobile apps, Add custom SAML app. Download its metadata for step 2.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.google.line2',
              'Enter the two values above (Google calls them Entity ID and ACS URL). Set the name identifier to Persistent, from the primary email, and map it to email.'
            )}
          </li>
          <li>
            {t('admin.ssoSetup.google.line3', 'User access: turn the app on for who may sign in.')}
          </li>
        </>
      )}
      {vendor === 'saml' && (
        <>
          <li>
            {t(
              'admin.ssoSetup.other.line1',
              'Create a SAML 2.0 app. Upload the file, or enter the two values above.'
            )}
          </li>
          <li>
            {t(
              'admin.ssoSetup.other.line2',
              'Set the name identifier to Persistent and send the e-mail address as email.'
            )}
          </li>
          <li>{t('admin.ssoSetup.other.line3', 'Assign who may sign in.')}</li>
        </>
      )}
    </ol>
  )
}

/** Step 2's title and where the provider shows its metadata. */
export function metadataStepText(
  vendor: SamlVendor,
  t: Translate
): { title: string; hint: string } {
  switch (vendor) {
    case 'entra':
      return {
        title: t('admin.ssoSetup.idp.entra.title2', "Paste Entra's metadata URL"),
        hint: t(
          'admin.ssoSetup.idp.entra.hint2',
          'In the Entra application: Single sign-on, SAML Certificates, App Federation Metadata Url.'
        ),
      }
    case 'okta':
      return {
        title: t('admin.ssoSetup.idp.okta.title2', "Paste Okta's metadata URL"),
        hint: t('admin.ssoSetup.idp.okta.hint2', 'In the Okta app: Sign On, Metadata URL.'),
      }
    case 'google':
      return {
        title: t('admin.ssoSetup.idp.google.title2', "Upload Google's metadata file"),
        hint: t(
          'admin.ssoSetup.idp.google.hint2',
          'The file from Download metadata in the previous step.'
        ),
      }
    default:
      return {
        title: t('admin.ssoSetup.idp.other.title2', "Import your identity provider's metadata"),
        hint: t('admin.ssoSetup.idp.other.hint2', 'Its metadata URL or its metadata file.'),
      }
  }
}
