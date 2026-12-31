'use client'

import { CAPABILITY_COLOR_CHOICES } from '@/lib/capability-colors'
import { TAG_SWATCH_CLASS } from '@/lib/tag-colors'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { getErrorMessage } from '@/lib/api/error-handler'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

import { useTranslation } from '@/context/i18n-provider'
import { getCategoryOptions, getIconOptions } from './capability-options'
import { codeNameFrom, codeNameProblem } from '../lib/code-name'
import { useCreateCapability } from '@/lib/api/capability-hooks'

type Translate = ReturnType<typeof useTranslation>['t']

/** Checked before sending, with the API's own rules, so a refused name is said at its field. */
const createCapabilitySchema = (t: Translate) => {
  const displayLength = t('scans.capabilities.dialog.displayNameLength', 'Use 2 to 100 characters')
  return z.object({
    name: z.string().superRefine((name, ctx) => {
      const problem = codeNameProblem(name)
      if (!problem) return
      ctx.addIssue({
        code: 'custom',
        message: {
          length: t('scans.capabilities.dialog.codeNameLength', 'Use 2 to 50 characters'),
          form: t(
            'scans.capabilities.dialog.codeNameForm',
            'Use lowercase letters, digits and hyphens between them, starting with a letter'
          ),
          reserved: t(
            'scans.capabilities.dialog.codeNameReserved',
            'This name is kept for the platform, choose another'
          ),
        }[problem],
      })
    }),
    display_name: z.string().min(2, displayLength).max(100, displayLength),
    description: z
      .string()
      .max(500, t('scans.capabilities.dialog.descriptionLength', 'Use at most 500 characters'))
      .optional(),
    icon: z.string(),
    color: z.string(),
    category: z.string().optional(),
  })
}

type CreateCapabilityFormData = z.infer<ReturnType<typeof createCapabilitySchema>>

const COLOR_OPTIONS = CAPABILITY_COLOR_CHOICES.map((value) => ({
  value,
  label: value.charAt(0).toUpperCase() + value.slice(1),
}))

interface CreateCapabilityDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess?: () => void
}

export function CreateCapabilityDialog({
  open,
  onOpenChange,
  onSuccess,
}: CreateCapabilityDialogProps) {
  const { t } = useTranslation()
  const ICON_OPTIONS = getIconOptions(t)
  const CATEGORY_OPTIONS = getCategoryOptions(t)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const { trigger: createCapability } = useCreateCapability()

  const form = useForm<CreateCapabilityFormData>({
    resolver: zodResolver(createCapabilitySchema(t)),
    defaultValues: {
      name: '',
      display_name: '',
      description: '',
      icon: 'zap',
      color: 'blue',
      category: undefined,
    },
  })

  const handleSubmit = async (data: CreateCapabilityFormData) => {
    setIsSubmitting(true)
    try {
      await createCapability(data)
      toast.success(
        t('scans.capabilities.toast.created', 'Capability "{name}" created', {
          name: data.display_name,
        })
      )
      form.reset()
      onOpenChange(false)
      onSuccess?.()
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to create capability'))
    } finally {
      setIsSubmitting(false)
    }
  }

  // The code name follows the display name until somebody writes their own.
  const handleDisplayNameChange = (value: string) => {
    const { name, display_name: before } = form.getValues()
    const shouldValidate = form.formState.isSubmitted
    form.setValue('display_name', value, { shouldValidate })
    if (!name || name === codeNameFrom(before)) {
      form.setValue('name', codeNameFrom(value), { shouldValidate })
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('scans.capabilities.dialog.createTitle', 'Create custom capability')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'scans.capabilities.dialog.createDescription',
              'Add a new capability to categorize what your tools can do.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div>
            <Form {...form}>
              <form onSubmit={form.handleSubmit(handleSubmit)} className="space-y-4">
                <FormField
                  control={form.control}
                  name="display_name"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>
                        {t('scans.capabilities.dialog.displayName', 'Display name')}
                      </FormLabel>
                      <FormControl>
                        <Input
                          placeholder={t(
                            'scans.capabilities.dialog.displayNamePlaceholder',
                            'e.g., Web application security'
                          )}
                          {...field}
                          onChange={(e) => handleDisplayNameChange(e.target.value)}
                        />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <FormField
                  control={form.control}
                  name="name"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('scans.capabilities.dialog.codeName', 'Code name')}</FormLabel>
                      <FormControl>
                        <Input
                          placeholder={t(
                            'scans.capabilities.dialog.codeNamePlaceholder',
                            'e.g., web-security'
                          )}
                          {...field}
                        />
                      </FormControl>
                      <FormDescription>
                        {t(
                          'scans.capabilities.dialog.codeNameHint',
                          'Lowercase letters, digits and hyphens'
                        )}
                      </FormDescription>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <FormField
                  control={form.control}
                  name="description"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>
                        {t('scans.capabilities.dialog.description', 'Description')}
                      </FormLabel>
                      <FormControl>
                        <Textarea
                          placeholder={t(
                            'scans.capabilities.dialog.descriptionPlaceholder',
                            'Describe what this capability represents...'
                          )}
                          rows={3}
                          {...field}
                        />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                {/* Responsive: stack on mobile, 3 cols on sm+ */}
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                  <FormField
                    control={form.control}
                    name="category"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t('scans.capabilities.dialog.category', 'Category')}</FormLabel>
                        <Select onValueChange={field.onChange} value={field.value}>
                          <FormControl>
                            <SelectTrigger className="w-full">
                              <SelectValue
                                placeholder={t('scans.capabilities.dialog.select', 'Select')}
                              />
                            </SelectTrigger>
                          </FormControl>
                          <SelectContent>
                            {CATEGORY_OPTIONS.map((opt) => (
                              <SelectItem key={opt.value} value={opt.value}>
                                {opt.label}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <FormField
                    control={form.control}
                    name="icon"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t('scans.capabilities.dialog.icon', 'Icon')}</FormLabel>
                        <Select onValueChange={field.onChange} value={field.value}>
                          <FormControl>
                            <SelectTrigger className="w-full">
                              <SelectValue
                                placeholder={t('scans.capabilities.dialog.select', 'Select')}
                              />
                            </SelectTrigger>
                          </FormControl>
                          <SelectContent>
                            {ICON_OPTIONS.map((opt) => (
                              <SelectItem key={opt.value} value={opt.value}>
                                {opt.label}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <FormField
                    control={form.control}
                    name="color"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t('scans.capabilities.dialog.color', 'Color')}</FormLabel>
                        <Select onValueChange={field.onChange} value={field.value}>
                          <FormControl>
                            <SelectTrigger className="w-full">
                              <SelectValue
                                placeholder={t('scans.capabilities.dialog.select', 'Select')}
                              />
                            </SelectTrigger>
                          </FormControl>
                          <SelectContent>
                            {COLOR_OPTIONS.map((opt) => (
                              <SelectItem key={opt.value} value={opt.value}>
                                <span className="inline-flex items-center gap-2">
                                  <span
                                    aria-hidden
                                    className={`size-2 rounded-full ${TAG_SWATCH_CLASS[opt.value]}`}
                                  />
                                  {opt.label}
                                </span>
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </div>
              </form>
            </Form>
          </div>
        </DialogBody>
        <DialogFooter className="flex-col sm:flex-row">
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={isSubmitting}
            className="w-full sm:w-auto"
          >
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button
            type="submit"
            disabled={isSubmitting}
            onClick={form.handleSubmit(handleSubmit)}
            className="w-full sm:w-auto"
          >
            {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
            {t('scans.capabilities.dialog.createSubmit', 'Create capability')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
