-- When the stored files of a content pack were first found gone (a database
-- restored without the file storage, a lost volume). NULL: no read has found
-- them missing. Set by the read that fails, cleared when the files are back;
-- the platform console's Health page counts them.

ALTER TABLE content_pack_blobs ADD COLUMN missing_since timestamptz;
ALTER TABLE platform_content_pack_blobs ADD COLUMN missing_since timestamptz;
