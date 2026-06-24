import { sqliteTable, text, integer, primaryKey } from 'drizzle-orm/sqlite-core';

export const users = sqliteTable('users', {
  id: text('id').primaryKey(),
  role: text('role').notNull(),
  email: text('email').unique().notNull(),
  passwordHash: text('password_hash').notNull(),
  hashVersion: integer('hash_version').notNull(),
  name: text('name').notNull(),
  phone: text('phone'),
  company: text('company'),
  category: text('category'),
  profileData: text('profile_data'), // Stored as JSON string
  referralCode: text('referral_code'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at'),
  lockoutUntil: text('lockout_until'),
  loginAttempts: integer('login_attempts').default(0),
  resetCode: text('reset_code'),
  resetCodeExpires: text('reset_code_expires'),
  lastPasswordChange: text('last_password_change')
});

export const submissions = sqliteTable('submissions', {
  id: text('id').primaryKey(),
  type: text('type').notNull(),
  data: text('data').notNull(), // JSON string
  status: text('status').notNull(),
  passwordHash: text('password_hash'),
  hashVersion: integer('hash_version'),
  timestamp: text('timestamp').notNull(),
  updatedAt: text('updated_at')
});

export const teams = sqliteTable('teams', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  createdBy: text('created_by').notNull().references(() => users.id, { onDelete: 'cascade' }),
  createdAt: text('created_at').notNull()
});

export const teamMembers = sqliteTable('team_members', {
  teamId: text('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  userId: text('user_id').notNull().references(() => users.id, { onDelete: 'cascade' })
}, (table) => ({
  pk: primaryKey({ columns: [table.teamId, table.userId] })
}));

export const teamInvitations = sqliteTable('team_invitations', {
  id: text('id').primaryKey(),
  teamId: text('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  teamName: text('team_name').notNull(),
  inviterId: text('inviter_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  inviterName: text('inviter_name').notNull(),
  inviteeId: text('invitee_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  status: text('status').default('pending').notNull(),
  createdAt: text('created_at').notNull()
});

export const teamChats = sqliteTable('team_chats', {
  id: text('id').primaryKey(),
  teamId: text('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  senderId: text('sender_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  message: text('message').notNull(),
  timestamp: text('timestamp').notNull()
});

export const projects = sqliteTable('projects', {
  id: text('id').primaryKey(),
  clientId: text('client_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  description: text('description').notNull(),
  deliverables: text('deliverables').notNull(),
  timeline: text('timeline').notNull(),
  status: text('status').notNull(),
  statusHistory: text('status_history').notNull(), // JSON string array
  assignedTo: text('assigned_to').references(() => users.id, { onDelete: 'set null' }),
  assignedTeamId: text('assigned_team_id').references(() => teams.id, { onDelete: 'set null' }),
  assignedAt: text('assigned_at'),
  createdAt: text('created_at').notNull(),
  ohProvided: integer('oh_provided').default(0), // 0 or 1
  ohName: text('oh_name'),
  ohReferralCode: text('oh_referral_code')
});

export const supportTickets = sqliteTable('support_tickets', {
  id: text('id').primaryKey(),
  clientId: text('client_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  projectId: text('project_id').references(() => projects.id, { onDelete: 'set null' }),
  subject: text('subject').notNull(),
  message: text('message').notNull(),
  status: text('status').default('Open').notNull(),
  adminReply: text('admin_reply'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull()
});

export const bugReports = sqliteTable('bug_reports', {
  id: text('id').primaryKey(),
  userId: text('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  userName: text('user_name').notNull(),
  userRole: text('user_role').notNull(),
  message: text('message').notNull(),
  createdAt: text('created_at').notNull()
});

export const rateLimits = sqliteTable('rate_limits', {
  key: text('key').primaryKey(),
  count: integer('count').notNull(),
  timestamp: integer('timestamp').notNull()
});
