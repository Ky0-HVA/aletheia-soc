export type PortalRole = 'soc_analyst' | 'soc_lead' | 'soc_engineer' | 'tenant_ops' | 'tenant_user'

export const ALL_PORTAL_ROLES: readonly PortalRole[] = [
  'soc_analyst',
  'soc_lead',
  'soc_engineer',
  'tenant_ops',
  'tenant_user',
] as const

export const ROLE_RANK: Record<PortalRole, number> = {
  tenant_user: 0,
  tenant_ops: 1,
  soc_analyst: 2,
  soc_engineer: 3,
  soc_lead: 4,
}

export const BLOCKED_SYSTEM_ACCOUNTS = ['administrator', 'kira', 'tora', 'vera', 'aletheia'] as const

export type RbacContext = {
  role: PortalRole
  platformOwner?: boolean
  userSub: string
  authorSub?: string
}

export type RbacAction =
  | 'parse_preview'
  | 'parser_draft'
  | 'parser_approve'
  | 'parser_replay_unparsed'
  | 'source_onboard'
  | 'import_backfill'
  | 'sigma_toggle_tenant_ke'
  | 'sigma_bundle_draft'
  | 'sigma_bundle_approve'
  | 'sigma_bundle_activate'
  | 'playbook_draft'
  | 'playbook_approve'
  | 'grouping_draft'
  | 'grouping_approve_standard'
  | 'grouping_approve_merge_loosen'
  | 'case_challenge'
  | 'response_reversible'
  | 'response_dual_control'
  | 'platform_sys_audit'
  | 'privileged_audit_sys'
  | 'privileged_audit_tenant'
  | 'hunt_view_sql'
  | 'hunt_run_promote'
  | 'vuln_triage_technical'
  | 'vuln_risk_accept_ttl'
  | 'case_agent_request'
  | 'case_enum_challenge'
  | 'case_record_verdict'
  | 'env_propose_tenant'
  | 'env_approve_tenant_proposal'
  | 'env_approve_soc_on_behalf'
  | 'response_execute_dedicated'
  | 'response_execute_shared_mssp'
  | 'response_second_approve'
  | 'response_veto_enum'

export type RbacDecision = {
  allowed: boolean
  requiresStepUp: boolean
  requiresDualControl: boolean
  sameAuthorBlocked: boolean
  requiredRoles: string
  reasonVi: string
  reasonEn: string
}

export function normalizePortalRole(rawRole: string): PortalRole {
  if (
    rawRole === 'soc_analyst' ||
    rawRole === 'soc_lead' ||
    rawRole === 'soc_engineer' ||
    rawRole === 'tenant_ops' ||
    rawRole === 'tenant_user'
  ) {
    return rawRole
  }
  return 'tenant_user'
}

export function canViewRuleOrPlaybookBody(role: PortalRole): boolean {
  return role === 'soc_analyst' || role === 'soc_lead' || role === 'soc_engineer'
}

export function isSocRole(role: PortalRole): boolean {
  return canViewRuleOrPlaybookBody(role)
}

export function formatPersonRef(
  actorName: string,
  actorRole: 'soc_analyst' | 'soc_lead' | 'soc_engineer',
  viewerRole: PortalRole,
): string {
  if (isSocRole(viewerRole)) return actorName
  return actorRole === 'soc_engineer' ? 'SOC Engineer' : 'SOC Analyst'
}

export function checkPermission(ctx: RbacContext, action: RbacAction): RbacDecision {
  const { role, platformOwner = false, userSub, authorSub } = ctx
  const sameAuthor = Boolean(authorSub && userSub && authorSub === userSub)

  const deny = (
    requiredRoles: string,
    reasonVi: string,
    reasonEn: string,
    opts: Partial<Pick<RbacDecision, 'requiresStepUp' | 'requiresDualControl' | 'sameAuthorBlocked'>> = {},
  ): RbacDecision => ({
    allowed: false,
    requiresStepUp: Boolean(opts.requiresStepUp),
    requiresDualControl: Boolean(opts.requiresDualControl),
    sameAuthorBlocked: Boolean(opts.sameAuthorBlocked),
    requiredRoles,
    reasonVi,
    reasonEn,
  })

  const allow = (
    requiredRoles: string,
    reasonVi: string,
    reasonEn: string,
    opts: Partial<Pick<RbacDecision, 'requiresStepUp' | 'requiresDualControl'>> = {},
  ): RbacDecision => ({
    allowed: true,
    requiresStepUp: Boolean(opts.requiresStepUp),
    requiresDualControl: Boolean(opts.requiresDualControl),
    sameAuthorBlocked: false,
    requiredRoles,
    reasonVi,
    reasonEn,
  })

  switch (action) {
    case 'parse_preview':
    case 'parser_draft':
    case 'import_backfill':
      if (role === 'tenant_user') {
        return deny(
          'tenant_ops, soc_analyst, soc_lead, soc_engineer',
          'tenant_user chỉ có quyền xem nguồn log.',
          'tenant_user can only view log sources.',
        )
      }
      return allow(
        'tenant_ops, SOC',
        role === 'tenant_ops'
          ? 'Được thử Parser cho Tenant của mình. Log mẫu không được lưu.'
          : 'Được thử và soạn Parser cho Tenant đã chọn.',
        role === 'tenant_ops'
          ? 'Can test parsers for your own tenant. Samples are not stored.'
          : 'Can test and draft parsers for the selected tenant.',
        { requiresStepUp: action === 'import_backfill' },
      )

    case 'source_onboard':
      if (role === 'tenant_user') {
        return deny(
          'tenant_ops, soc_engineer, soc_lead',
          'tenant_user không được thêm nguồn log.',
          'tenant_user cannot add log sources.',
        )
      }
      if (role === 'soc_analyst') {
        return deny(
          'tenant_ops, soc_engineer, soc_lead',
          'soc_analyst được gửi yêu cầu. soc_engineer hoặc tenant_ops cấu hình nguồn log.',
          'soc_analyst can request a source. soc_engineer or tenant_ops configures it.',
        )
      }
      return allow(
        'tenant_ops, soc_engineer, soc_lead',
        'Được cấu hình nguồn log. Credential được cấp ngoài Portal.',
        'Can configure log sources. Credentials are issued outside the Portal.',
      )

    case 'parser_approve':
      if (role !== 'soc_engineer' && role !== 'soc_lead') {
        return deny(
          'soc_engineer, soc_lead (khác người soạn)',
          'Chỉ soc_engineer hoặc soc_lead được duyệt Parser.',
          'Only soc_engineer or soc_lead can approve parsers.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_engineer, soc_lead (khác người soạn)',
          'Người soạn không được tự duyệt Parser.',
          'The author cannot approve their own parser.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_engineer, soc_lead (khác người soạn)',
        'Được duyệt Parser của người khác sau khi xác thực MFA.',
        'Can approve another author’s parser after MFA.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'parser_replay_unparsed':
      if (role === 'soc_engineer' || role === 'soc_lead' || role === 'tenant_ops') {
        return allow(
          'tenant_ops, soc_engineer, soc_lead',
          'Được Replay log chưa parse bằng Parser đã duyệt.',
          'Can replay unparsed logs through an approved parser.',
        )
      }
      return deny(
        'tenant_ops, soc_engineer, soc_lead',
        'Chỉ tenant_ops, soc_engineer hoặc soc_lead được Replay log chưa parse.',
        'Only tenant_ops, soc_engineer or soc_lead can replay unparsed logs.',
      )

    case 'sigma_toggle_tenant_ke':
      if (role === 'tenant_ops') {
        return allow(
          'tenant_ops',
          'Được đề xuất ngoại lệ có thời hạn. Rule vẫn hoạt động.',
          'Can propose a time-limited exception. The rule stays on.',
        )
      }
      if (isSocRole(role)) {
        return allow(
          'soc_analyst, soc_lead, soc_engineer',
          'Được đề xuất ngoại lệ. tenant_ops là người duyệt.',
          'Can propose an exception. tenant_ops approves it.',
        )
      }
      return deny(
        'tenant_ops, SOC',
        'tenant_user chỉ có quyền xem Rule của Tenant.',
        'tenant_user can only view the tenant’s rules.',
      )

    case 'sigma_bundle_draft':
    case 'playbook_draft':
    case 'grouping_draft':
      if (role !== 'soc_engineer') {
        return deny(
          'soc_engineer',
          'Chỉ soc_engineer được soạn Sigma, Playbook và SOP gom Alert.',
          'Only soc_engineer can draft Sigma rules, playbooks and alert grouping policies.',
        )
      }
      return allow(
        'soc_engineer',
        'Được soạn nháp và Replay trước khi gửi duyệt.',
        'Can draft and replay before requesting approval.',
      )

    case 'sigma_bundle_approve':
    case 'playbook_approve':
    case 'grouping_approve_standard':
      if (role !== 'soc_lead') {
        return deny(
          'soc_lead (khác người soạn)',
          'Cần soc_lead duyệt phát hành. Người soạn không được tự duyệt.',
          'A soc_lead other than the author must approve the release.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_lead (khác người soạn)',
          'Người soạn không được tự duyệt bản nháp.',
          'The author cannot approve their own draft.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_lead (khác người soạn)',
        'Được duyệt khi Replay có đủ dữ liệu. Cần MFA.',
        'Can approve once the replay has enough data. MFA required.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'grouping_approve_merge_loosen':
      if (role !== 'soc_lead' || !platformOwner) {
        return deny(
          'soc_lead có platform_owner (hai người)',
          'MERGE không thể hoàn tác. Cần soc_lead có platform_owner và người duyệt thứ hai.',
          'MERGE cannot be undone. Needs a soc_lead with platform_owner and a second approver.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_lead có platform_owner (khác người soạn)',
          'Người soạn không được tự duyệt nới điều kiện MERGE.',
          'The author cannot approve their own MERGE change.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_lead có platform_owner',
        'Được duyệt sau khi xem từng cặp MERGE mới. Cần MFA và người duyệt thứ hai.',
        'Can approve after reviewing each new MERGE pair. Needs MFA and a second approver.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'sigma_bundle_activate':
      if (role === 'soc_engineer' || role === 'soc_lead') {
        return allow(
          'soc_engineer, soc_lead',
          'Được kích hoạt hoặc Rollback Bundle đã duyệt. Cần MFA.',
          'Can activate or roll back an approved bundle. MFA required.',
          { requiresStepUp: true },
        )
      }
      return deny(
        'soc_engineer, soc_lead',
        'Chỉ soc_engineer hoặc soc_lead được kích hoạt hoặc Rollback Bundle.',
        'Only soc_engineer or soc_lead can activate or roll back bundles.',
        { requiresStepUp: true },
      )

    case 'case_challenge':
    case 'response_reversible':
      if (!isSocRole(role)) {
        return deny(
          'soc_analyst, soc_lead, soc_engineer',
          'Khách hàng không có quyền thực hiện thao tác SOC này.',
          'Customers cannot perform this SOC action.',
          { requiresStepUp: action === 'response_reversible' },
        )
      }
      return allow(
        'soc_analyst, soc_lead, soc_engineer',
        'Được thao tác trong các Tenant được cấp quyền.',
        'Allowed within your assigned tenants.',
        { requiresStepUp: action !== 'case_challenge' },
      )

    case 'response_dual_control':
      if (role !== 'soc_lead') {
        return deny(
          'soc_lead (người duyệt thứ hai)',
          'Cô lập nhiều Host hoặc hành động không thể hoàn tác cần soc_lead duyệt thứ hai.',
          'Isolating several hosts, or any irreversible action, needs a second approval from soc_lead.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_lead (khác người soạn)',
          'Người yêu cầu không được duyệt thứ hai.',
          'The requester cannot be the second approver.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_lead (khác người soạn)',
        'Được duyệt thứ hai cho yêu cầu của người khác. Cần MFA.',
        'Can give the second approval on another person’s request. MFA required.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'platform_sys_audit':
    case 'privileged_audit_sys':
      if (role === 'soc_lead' || role === 'soc_engineer') {
        return allow(
          'soc_lead, soc_engineer',
          'Được xem Telemetry toàn hệ thống, Tenant sys và nhật ký đặc quyền.',
          'Can read platform telemetry, the sys tenant and the privileged audit log.',
        )
      }
      return deny(
        'soc_lead, soc_engineer',
        'Chỉ soc_lead và soc_engineer được xem dữ liệu toàn hệ thống.',
        'Only soc_lead and soc_engineer can view platform-wide data.',
      )

    case 'privileged_audit_tenant':
      if (role === 'soc_lead' || role === 'soc_engineer' || role === 'tenant_ops') {
        return allow(
          'soc_lead, soc_engineer, tenant_ops',
          role === 'tenant_ops'
            ? 'Chỉ xem được nhật ký của Tenant mình. Tên nhân viên SOC được ẩn.'
            : 'Được xem nhật ký đặc quyền trên toàn hệ thống.',
          role === 'tenant_ops'
            ? 'Can view only your own tenant’s log. SOC names are hidden.'
            : 'Can view the privileged audit log for the whole platform.',
        )
      }
      return deny(
        'soc_lead, soc_engineer, tenant_ops',
        '403 · soc_analyst và tenant_user không có quyền xem nhật ký đặc quyền.',
        '403 · soc_analyst and tenant_user cannot view the privileged audit log.',
      )

    case 'hunt_view_sql':
    case 'hunt_run_promote':
      if (isSocRole(role)) {
        return allow(
          'soc_analyst, soc_lead, soc_engineer',
          'Được xem SQL Hunt, đối chiếu log thô và mở Case từ kết quả Hunt.',
          'Can view hunt SQL, compare raw logs and open a case from a hunt result.',
        )
      }
      return deny(
        'soc_analyst, soc_lead, soc_engineer',
        'Chỉ SOC được xem SQL Hunt và chạy Hunt.',
        'Only SOC roles can view hunt SQL and run hunts.',
      )

    case 'vuln_triage_technical':
      if (isSocRole(role)) {
        return allow(
          'soc_analyst, soc_lead, soc_engineer',
          'Được đánh giá kỹ thuật lỗ hổng kèm bằng chứng.',
          'Can record a technical assessment with evidence.',
        )
      }
      return deny(
        'soc_analyst, soc_lead, soc_engineer',
        'Chỉ SOC được đánh giá kỹ thuật lỗ hổng.',
        'Only SOC roles can record a technical assessment.',
      )

    case 'vuln_risk_accept_ttl':
      if (role === 'tenant_ops') {
        return allow(
          'tenant_ops',
          'Được chấp nhận rủi ro tối đa 90 ngày. Cần MFA và lý do.',
          'Can accept the risk for up to 90 days. Needs MFA and a reason.',
          { requiresStepUp: true },
        )
      }
      return deny(
        'tenant_ops',
        'Chỉ tenant_ops được chấp nhận rủi ro.',
        'Only tenant_ops can accept the risk.',
        { requiresStepUp: true },
      )

    case 'case_agent_request':
      if (isSocRole(role)) {
        return allow(
          'soc_analyst, soc_lead, soc_engineer',
          'Được yêu cầu Kira hoặc VERA điều tra lại kèm lý do.',
          'Can ask Kira or VERA to reinvestigate, with a reason.',
        )
      }
      return deny(
        'soc_analyst, soc_lead, soc_engineer',
        'Khách hàng chỉ được chọn yêu cầu có sẵn.',
        'Customers can only pick a predefined request.',
      )

    case 'case_enum_challenge':
      if (isSocRole(role) || role === 'tenant_ops') {
        return allow(
          'SOC, tenant_ops',
          role === 'tenant_ops'
            ? 'Chỉ được phản biện bằng loại yêu cầu có sẵn.'
            : 'Được phản biện giả thuyết và yêu cầu kiểm tra lại.',
          role === 'tenant_ops'
            ? 'Can challenge only with a predefined request.'
            : 'Can challenge a hypothesis and request a recheck.',
        )
      }
      return deny(
        'SOC, tenant_ops',
        'tenant_user chỉ xem, không gửi yêu cầu điều tra.',
        'tenant_user is view-only and cannot request an investigation.',
      )

    case 'case_record_verdict':
      if (role === 'soc_analyst' || role === 'soc_lead') {
        return allow(
          'soc_analyst, soc_lead',
          'Được ghi Verdict. Cần MFA.',
          'Can record a verdict. MFA required.',
          { requiresStepUp: true },
        )
      }
      return deny(
        'soc_analyst, soc_lead',
        'Chỉ soc_analyst hoặc soc_lead được ghi Verdict và đóng Case.',
        'Only soc_analyst or soc_lead can record a verdict and close a case.',
        { requiresStepUp: true },
      )

    case 'env_propose_tenant':
      if (role === 'tenant_ops' || isSocRole(role)) {
        return allow(
          'tenant_ops, SOC',
          role === 'tenant_ops'
            ? 'Được đề xuất khai báo môi trường của Tenant.'
            : 'Được soạn thay khách hàng khi có Ticket. tenant_ops là người duyệt.',
          role === 'tenant_ops'
            ? 'Can propose environment declarations for the tenant.'
            : 'Can draft on the customer’s behalf with a ticket. tenant_ops approves it.',
        )
      }
      return deny('tenant_ops, SOC', 'tenant_user chỉ có quyền xem.', 'tenant_user is view-only.')

    case 'env_approve_tenant_proposal':
      if (role !== 'soc_engineer' && role !== 'soc_lead') {
        return deny(
          'soc_engineer, soc_lead (khác người soạn)',
          'Chỉ soc_engineer hoặc soc_lead được duyệt khai báo của khách hàng.',
          'Only soc_engineer or soc_lead can approve a customer declaration.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_engineer, soc_lead (khác người soạn)',
          'Người soạn không được tự duyệt đề xuất.',
          'The author cannot approve their own proposal.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_engineer, soc_lead (khác người soạn)',
        'Được duyệt sau khi Replay đề xuất. Cần MFA.',
        'Can approve after replaying the proposal. MFA required.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'env_approve_soc_on_behalf':
      if (role !== 'tenant_ops') {
        return deny(
          'tenant_ops',
          'Đề xuất do SOC soạn thay phải được tenant_ops duyệt.',
          'A proposal drafted by SOC must be approved by tenant_ops.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'tenant_ops (khác người soạn)',
          'Người soạn không được tự duyệt đề xuất.',
          'The author cannot approve their own proposal.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'tenant_ops (khác người soạn)',
        'Được duyệt đề xuất do SOC soạn thay. Cần MFA.',
        'Can approve a proposal drafted by SOC. MFA required.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'response_execute_dedicated':
      if (isSocRole(role) || role === 'tenant_ops') {
        return allow(
          'SOC, tenant_ops',
          'Được chạy lệnh có TTL trên Connector riêng của Tenant. Cần MFA.',
          'Can run TTL-bound commands on the tenant’s own connector. MFA required.',
          { requiresStepUp: true },
        )
      }
      return deny(
        'SOC, tenant_ops',
        'tenant_user không được chạy lệnh ứng phó.',
        'tenant_user cannot run response commands.',
        { requiresStepUp: true },
      )

    case 'response_execute_shared_mssp':
      if (role === 'soc_lead' || role === 'soc_engineer') {
        return allow(
          'soc_lead, soc_engineer',
          'Được chạy lệnh trên Connector dùng chung. Cần MFA và người duyệt thứ hai.',
          'Can run commands on the shared connector. Needs MFA and a second approver.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      return deny(
        'soc_lead, soc_engineer',
        'Chỉ soc_lead hoặc soc_engineer được chạy lệnh trên Connector dùng chung. Khách hàng có quyền phủ quyết.',
        'Only soc_lead or soc_engineer can run commands on the shared connector. Customers can veto.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'response_second_approve':
      if (role !== 'soc_lead') {
        return deny(
          'soc_lead (khác người yêu cầu)',
          'Cần soc_lead duyệt thứ hai cho dải CIDR hoặc nhiều Host.',
          'A CIDR range or several hosts need a second approval from soc_lead.',
          { requiresStepUp: true, requiresDualControl: true },
        )
      }
      if (sameAuthor) {
        return deny(
          'soc_lead (khác người soạn)',
          'Người yêu cầu không được duyệt thứ hai.',
          'The requester cannot be the second approver.',
          { requiresStepUp: true, requiresDualControl: true, sameAuthorBlocked: true },
        )
      }
      return allow(
        'soc_lead (khác người soạn)',
        'Được duyệt thứ hai. Cần MFA.',
        'Can give the second approval. MFA required.',
        { requiresStepUp: true, requiresDualControl: true },
      )

    case 'response_veto_enum':
      if (role === 'tenant_ops' || role === 'soc_lead') {
        return allow(
          'tenant_ops, soc_lead',
          'Được phủ quyết lệnh ứng phó trong tối đa 4 giờ.',
          'Can veto a response command for up to 4 hours.',
        )
      }
      return deny(
        'tenant_ops, soc_lead',
        'Chỉ tenant_ops hoặc soc_lead được phủ quyết lệnh ứng phó.',
        'Only tenant_ops or soc_lead can veto a response command.',
      )
  }
}
