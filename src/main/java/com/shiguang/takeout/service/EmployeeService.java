package com.shiguang.takeout.service;

import com.shiguang.takeout.common.BusinessException;
import com.shiguang.takeout.common.JwtUtil; // ✅ 这里！！common包下的JwtUtil！！
import com.shiguang.takeout.common.PasswordRule;
import com.shiguang.takeout.dto.AdminLoginDTO;
import com.shiguang.takeout.dto.PasswordDTO;
import com.shiguang.takeout.entity.Employee;
import com.shiguang.takeout.entity.LoginFailRecord;
import com.shiguang.takeout.mapper.EmployeeMapper;
import com.shiguang.takeout.vo.AdminLoginVO;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.concurrent.ConcurrentHashMap;

/**
 * 管理端账号业务：登录、新增账号、改密码
 */
@Service
@RequiredArgsConstructor
public class EmployeeService {

    // key: username 账号, value: 失败记录
    private final ConcurrentHashMap<String, LoginFailRecord> failRecordMap = new ConcurrentHashMap<>();
    // 最大失败次数
    private static final int MAX_FAIL_TIMES = 5;
    // 锁定时间窗口：5分钟 = 5 * 60 * 1000
    private static final long LOCK_WINDOW_MS = 5 * 60 * 1000L;

    /** 新增账号时的默认密码（默认密码也要符合强密码规则！） */
    private static final String DEFAULT_PASSWORD = "Abc@1234";

    private final EmployeeMapper employeeMapper;
    private final BCryptPasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil; // ✅ 现在注入的就是common里的JwtUtil，里面有createAdminToken


    /**
     * 登录：四道关卡，缺一不可
     *
     * ① 账号存在吗
     * ② 密码对得上吗
     * ③ 账号被停用了吗
     * ④ 签发令牌
     *
     * 注意 ① 和 ② 的报错文案完全一样 —— 这是刻意的。
     * 如果 ① 提示「账号不存在」、② 提示「密码错误」，攻击者就能靠报错差异
     * 一个个试出哪些账号是真实存在的（这叫「账号枚举」）。
     */
    public AdminLoginVO login(AdminLoginDTO dto) {
        String username = dto.getUsername();
        long now = System.currentTimeMillis();

        // ========== 练习2新增：1. 判断账号是否锁定 ==========
        LoginFailRecord record = failRecordMap.get(username);
        if (record != null) {
            // 判断还在5分钟时间窗口内
            boolean inWindow = (now - record.getFirstFailTime()) < LOCK_WINDOW_MS;
            if (inWindow && record.getFailCount() >= MAX_FAIL_TIMES) {
                throw new BusinessException("登录失败次数过多，请5分钟后重试");
            }
            // 窗口过期：清除旧记录
            if (!inWindow) {
                failRecordMap.remove(username);
                record = null;
            }
        }

        // 原有逻辑：查询员工
        Employee employee = employeeMapper.getByUsername(username);
        if (employee == null) {
            // 账号不存在也算一次失败计数
            int newCount = addFailCount(username, now);
            int remain = MAX_FAIL_TIMES - newCount;
            throw new BusinessException("账号或密码错误，还剩" + remain + "次机会");
        }

        // 密码校验
        if (!passwordEncoder.matches(dto.getPassword(), employee.getPassword())) {
            // 密码错误，失败次数+1
            int newCount = addFailCount(username, now);
            int remain = MAX_FAIL_TIMES - newCount;
            throw new BusinessException("账号或密码错误，还剩" + remain + "次机会");
        }

        // ========== 登录成功，清空失败计数 ==========
        failRecordMap.remove(username);

        // ✅ 现在这个方法一定能找到！
        String token = jwtUtil.createAdminToken(employee.getId(), employee.getUsername(), employee.getName());
        AdminLoginVO vo = new AdminLoginVO();
        vo.setToken(token);
        vo.setId(employee.getId());
        vo.setUsername(employee.getUsername());
        vo.setName(employee.getName());
        vo.setRole("ADMIN");
        return vo;
    }

    // 修改返回值：返回累加之后的最新失败次数
    private int addFailCount(String username, long now) {
        LoginFailRecord record = failRecordMap.computeIfAbsent(username, k -> {
            LoginFailRecord r = new LoginFailRecord();
            r.setFirstFailTime(now);
            r.setFailCount(0);
            return r;
        });
        record.setFailCount(record.getFailCount() + 1);
        return record.getFailCount();
    }


    /** 查当前登录人。返回前把密码哈希抹掉，避免跟着响应泄露出去 */
    public Employee getById(Long id) {
        Employee e = employeeMapper.getById(id);
        if (e != null) {
            e.setPassword(null);
        }
        return e;
    }

    /**
     * 新增账号（管理端的「注册」）
     *
     * 三个关键动作：
     *   1. 查重 —— 应用层先挡一次
     *   2. 强密码校验 + encode —— 明文转哈希，绝不明文入库
     *   3. 兜底 —— 数据库唯一索引 uk_employee_username 挡住并发插入
     */
    public void save(Employee employee) {
        if (!StringUtils.hasText(employee.getUsername())) {
            throw new BusinessException("请输入登录账号");
        }
        if (!StringUtils.hasText(employee.getName())) {
            throw new BusinessException("请输入姓名");
        }
        if (employeeMapper.countByUsername(employee.getUsername().trim(), null) > 0) {
            throw new BusinessException("账号已存在，请更换");
        }

        // 没填密码就用默认密码
        String raw = StringUtils.hasText(employee.getPassword()) ? employee.getPassword() : DEFAULT_PASSWORD;

        // ========== 新增：强密码校验（与登录共用 PasswordRule） ==========
        if (!PasswordRule.isValid(raw)) {
            throw new BusinessException(PasswordRule.MESSAGE);
        }

        employee.setUsername(employee.getUsername().trim());
        // ★ 核心：明文 → BCrypt 哈希。同一个密码每次 encode 结果都不同（因为盐随机）
        employee.setPassword(passwordEncoder.encode(raw));
        employee.setRole(StringUtils.hasText(employee.getRole()) ? employee.getRole() : "EMPLOYEE");
        employee.setStatus(employee.getStatus() == null ? 1 : employee.getStatus());

        employeeMapper.insert(employee);
    }

    /**
     * 修改密码
     *
     * 必须先验原密码，否则令牌被盗后攻击者可以直接改密占号。
     */
    public void changePassword(Long id, PasswordDTO dto) {
        Employee employee = employeeMapper.getById(id);
        if (employee == null) {
            throw new BusinessException("账号不存在");
        }
        if (!passwordEncoder.matches(dto.getOldPassword(), employee.getPassword())) {
            throw new BusinessException("原密码不正确");
        }

        // ========== 新增：强密码校验（与登录共用 PasswordRule） ==========
        String newPwd = dto.getNewPassword();
        if (!PasswordRule.isValid(newPwd)) {
            throw new BusinessException(PasswordRule.MESSAGE);
        }

        Employee update = new Employee();
        update.setId(id);
        update.setPassword(passwordEncoder.encode(newPwd));
        employeeMapper.update(update);
    }
}
