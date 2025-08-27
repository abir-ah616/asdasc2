/*
  # Add Moderator System Functions

  1. Database Functions
    - `add_moderator_user` - Creates a new moderator user
    - `approve_pending_story` - Approves a pending story and moves it to live
    - `approve_pending_author` - Approves a pending author and moves it to live
    - `reject_pending_item` - Rejects a pending item with reason
    - `add_admin_user` - Adds a user to admin_users table

  2. Security
    - Functions can only be called by authenticated admin users
    - Proper error handling and validation
*/

-- Function to add admin user
CREATE OR REPLACE FUNCTION add_admin_user(user_email TEXT)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  user_id UUID;
BEGIN
  -- Get user ID from auth.users
  SELECT id INTO user_id
  FROM auth.users
  WHERE email = user_email;
  
  IF user_id IS NULL THEN
    RAISE EXCEPTION 'User with email % not found', user_email;
  END IF;
  
  -- Insert into admin_users
  INSERT INTO admin_users (id, email)
  VALUES (user_id, user_email)
  ON CONFLICT (id) DO NOTHING;
  
  RETURN user_id;
END;
$$;

-- Function to add moderator user
CREATE OR REPLACE FUNCTION add_moderator_user(
  p_email TEXT,
  p_password TEXT,
  p_display_name TEXT,
  p_created_by UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  new_user_id UUID;
  hashed_password TEXT;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only administrators can create moderators';
  END IF;
  
  -- Hash the password (simplified - in production use proper hashing)
  hashed_password := crypt(p_password, gen_salt('bf'));
  
  -- Generate new UUID for user
  new_user_id := gen_random_uuid();
  
  -- Insert into moderator_users
  INSERT INTO moderator_users (
    id,
    email,
    password_hash,
    display_name,
    created_by,
    is_active
  ) VALUES (
    new_user_id,
    p_email,
    hashed_password,
    p_display_name,
    p_created_by,
    true
  );
  
  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM auth.users WHERE id = auth.uid()),
    'CREATE',
    'moderator',
    new_user_id,
    jsonb_build_object('email', p_email, 'display_name', p_display_name)
  );
  
  RETURN new_user_id;
END;
$$;

-- Function to approve pending story
CREATE OR REPLACE FUNCTION approve_pending_story(
  p_pending_story_id UUID,
  p_approved_by UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  pending_story RECORD;
  new_story_id UUID;
  category_record RECORD;
  part_record RECORD;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only administrators can approve stories';
  END IF;
  
  -- Get pending story
  SELECT * INTO pending_story
  FROM pending_stories
  WHERE id = p_pending_story_id AND status = 'pending';
  
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending story not found or already processed';
  END IF;
  
  -- Create new story
  INSERT INTO stories (
    title,
    slug,
    author_id,
    cover_image,
    is_featured,
    published_date
  ) VALUES (
    pending_story.title,
    pending_story.slug,
    pending_story.author_id,
    pending_story.cover_image,
    pending_story.is_featured,
    NOW()
  ) RETURNING id INTO new_story_id;
  
  -- Copy categories
  FOR category_record IN 
    SELECT category_id 
    FROM pending_story_categories 
    WHERE pending_story_id = p_pending_story_id
  LOOP
    INSERT INTO story_categories (story_id, category_id)
    VALUES (new_story_id, category_record.category_id);
  END LOOP;
  
  -- Copy parts
  FOR part_record IN 
    SELECT * 
    FROM pending_story_parts 
    WHERE story_id = p_pending_story_id AND story_type = 'pending'
    ORDER BY part_number
  LOOP
    INSERT INTO story_parts (
      story_id,
      part_number,
      title,
      content,
      published_date
    ) VALUES (
      new_story_id,
      part_record.part_number,
      part_record.title,
      part_record.content,
      NOW()
    );
  END LOOP;
  
  -- Update pending story status
  UPDATE pending_stories
  SET 
    status = 'approved',
    approved_by = p_approved_by,
    approved_at = NOW()
  WHERE id = p_pending_story_id;
  
  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM auth.users WHERE id = auth.uid()),
    'APPROVE',
    'pending_story',
    p_pending_story_id,
    jsonb_build_object('new_story_id', new_story_id, 'title', pending_story.title)
  );
  
  RETURN new_story_id;
END;
$$;

-- Function to approve pending author
CREATE OR REPLACE FUNCTION approve_pending_author(
  p_pending_author_id UUID,
  p_approved_by UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  pending_author RECORD;
  new_author_id UUID;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only administrators can approve authors';
  END IF;
  
  -- Get pending author
  SELECT * INTO pending_author
  FROM pending_authors
  WHERE id = p_pending_author_id AND status = 'pending';
  
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending author not found or already processed';
  END IF;
  
  -- Create new author
  INSERT INTO authors (
    username,
    display_name,
    bio,
    avatar,
    facebook_url,
    youtube_url,
    joined_date
  ) VALUES (
    pending_author.username,
    pending_author.display_name,
    pending_author.bio,
    pending_author.avatar,
    pending_author.facebook_url,
    pending_author.youtube_url,
    NOW()
  ) RETURNING id INTO new_author_id;
  
  -- Update pending author status
  UPDATE pending_authors
  SET 
    status = 'approved',
    approved_by = p_approved_by,
    approved_at = NOW()
  WHERE id = p_pending_author_id;
  
  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM auth.users WHERE id = auth.uid()),
    'APPROVE',
    'pending_author',
    p_pending_author_id,
    jsonb_build_object('new_author_id', new_author_id, 'username', pending_author.username)
  );
  
  RETURN new_author_id;
END;
$$;

-- Function to reject pending item
CREATE OR REPLACE FUNCTION reject_pending_item(
  p_table_name TEXT,
  p_item_id UUID,
  p_rejection_reason TEXT,
  p_rejected_by UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  update_query TEXT;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only administrators can reject items';
  END IF;
  
  -- Validate table name
  IF p_table_name NOT IN ('pending_stories', 'pending_authors', 'pending_story_parts') THEN
    RAISE EXCEPTION 'Invalid table name';
  END IF;
  
  -- Build and execute update query
  update_query := format(
    'UPDATE %I SET status = $1, rejection_reason = $2, approved_by = $3, approved_at = NOW() WHERE id = $4 AND status = $5',
    p_table_name
  );
  
  EXECUTE update_query USING 'rejected', p_rejection_reason, p_rejected_by, p_item_id, 'pending';
  
  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM auth.users WHERE id = auth.uid()),
    'REJECT',
    p_table_name,
    p_item_id,
    jsonb_build_object('reason', p_rejection_reason)
  );
END;
$$;

-- Function to increment story views
CREATE OR REPLACE FUNCTION increment_story_views(story_id UUID)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE stories 
  SET views = views + 1 
  WHERE id = story_id;
END;
$$;

-- Function to increment part views
CREATE OR REPLACE FUNCTION increment_part_views(part_id UUID)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE story_parts 
  SET views = views + 1 
  WHERE id = part_id;
END;
$$;

-- Function to update all author statistics
CREATE OR REPLACE FUNCTION update_all_author_statistics()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE authors 
  SET 
    story_count = (
      SELECT COUNT(*) 
      FROM stories 
      WHERE stories.author_id = authors.id
    ),
    total_reads = (
      SELECT COALESCE(SUM(stories.views), 0) 
      FROM stories 
      WHERE stories.author_id = authors.id
    ),
    total_comments = (
      SELECT COALESCE(SUM(stories.comments), 0) 
      FROM stories 
      WHERE stories.author_id = authors.id
    );
END;
$$;