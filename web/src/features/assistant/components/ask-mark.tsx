/** The mark on the assistant's button: one colour, that of the text around it. */
export function AskMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true" focusable="false">
      <path
        fill="currentColor"
        fillRule="evenodd"
        d="M12 1.4L20.6 4.4V11C20.6 16.6 16.9 20.9 12 22.7C7.1 20.9 3.4 16.6 3.4 11V4.4ZM7.3 8.4L12.4 6.6L23.6 12.2L16.5 14.5L15.4 16L14.9 19.1L10.2 17.8L7 14.4L6.3 11.1ZM10.9 9L15 11.1L12.2 11.9Z"
      />
    </svg>
  )
}
