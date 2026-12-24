### Fixed: custom property names keep letters outside English

- A property name with other letters, such as "Địa điểm", was damaged when an asset was created, and a few letters made the save fail. The name is now stored as written. Names in English letters are stored as before, and the platform's own property names are still refused.
- Names damaged earlier are not renamed. Saving the asset with the right name, or a later report that has it, adds the right one beside the old one. Filters, exports and ticket mappings that name the damaged one keep pointing at the old name: change them by hand.
- Docs: none (names are now stored as written, which is what the API describes)
