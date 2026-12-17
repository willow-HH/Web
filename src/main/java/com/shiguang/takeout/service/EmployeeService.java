package com.shiguang.takeout.service;

import com.shiguang.takeout.common.BusinessException;
import com.shiguang.takeout.common.JwtUtil;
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

import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

@Service
@RequiredArgsConstructor
public class EmployeeService {

    private final ConcurrentHashMap<String, LoginFailRecord> failRecordMap = new ConcurrentHashMap<>();
    private static final int MAX_FAIL_TIMES = 5;
    private static final long LOCK_WINDOW_MS = 5 * 60 * 1000L;
    private static final String DEFAULT_PASSWORD = "Abc@1234";

    private final EmployeeMapper employeeMapper;
    private final BCryptPasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;

    public AdminLoginVO login(AdminLoginDTO dto) {
        String username = dto.getUsername();
        long now = System.currentTimeMillis();

        LoginFailRecord record = failRecordMap.get(username);
        if (record != null) {
            boolean inWindow = (now - record.getFirstFailTime()) < LOCK_WINDOW_MS;
            if (inWindow && record.getFailCount() >= MAX_FAIL_TIMES) {
                throw new BusinessException("登录失败次数过多，请5分钟后重试");
            }
            if (!inWindow) {
                failRecordMap.remove(username);
                record = null;
            }
        }

        Employee employee = employeeMapper.getByUsername(username);
        if (employee == null) {
            int newCount = addFailCount(username, now);
            int remain = MAX_FAIL_TIMES - newCount;
            throw new BusinessException("账号或密码错误，还剩" + remain + "次机会");
        }

        if (!passwordEncoder.matches(dto.getPassword(), employee.getPassword())) {
            int newCount = addFailCount(username, now);
            int remain = MAX_FAIL_TIMES - newCount;
            throw new BusinessException("账号或密码错误，还剩" + remain + "次机会");
        }

        failRecordMap.remove(username);
        String token = jwtUtil.createAdminToken(employee.getId(), employee.getUsername(), employee.getName());
        AdminLoginVO vo = new AdminLoginVO();
        vo.setToken(token);
        vo.setId(employee.getId());
        vo.setUsername(employee.getUsername());
        vo.setName(employee.getName());
        vo.setRole("ADMIN");
        return vo;
    }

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

    // 1. 按编号查账号，不存在返回 null
    public Employee getById(Long id) {
        Employee e = employeeMapper.getById(id);
        if (e != null) {
            e.setPassword(null);
        }
        return e;
    }

    // 2. 可选条件列表：name、status，四种组合
    public List<Employee> listByCondition(String name, Integer status) {
        if (!StringUtils.hasText(name)) {
            name = null;
        }
        return employeeMapper.listByCondition(name, status);
    }

    // 3. 批量停用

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

        String raw = StringUtils.hasText(employee.getPassword()) ? employee.getPassword() : DEFAULT_PASSWORD;
        if (!PasswordRule.isValid(raw)) {
            throw new BusinessException(PasswordRule.MESSAGE);
        }

        employee.setUsername(employee.getUsername().trim());
        employee.setPassword(passwordEncoder.encode(raw));
        employee.setRole(StringUtils.hasText(employee.getRole()) ? employee.getRole() : "EMPLOYEE");
        employee.setStatus(employee.getStatus() == null ? 1 : employee.getStatus());
        employeeMapper.insert(employee);
    }

    public void changePassword(Long id, PasswordDTO dto) {
        Employee employee = employeeMapper.getById(id);
        if (employee == null) {
            throw new BusinessException("账号不存在");
        }
        if (!passwordEncoder.matches(dto.getOldPassword(), employee.getPassword())) {
            throw new BusinessException("原密码不正确");
        }
        String newPwd = dto.getNewPassword();
        if (!PasswordRule.isValid(newPwd)) {
            throw new BusinessException(PasswordRule.MESSAGE);
        }
        Employee update = new Employee();
        update.setId(id);
        update.setPassword(passwordEncoder.encode(newPwd));
        employeeMapper.update(update);
    }

    public void batchDisable(List<Long> ids) {
        // 可以在这里加校验：空数组抛异常
        if (ids == null || ids.isEmpty()) {
            throw new BusinessException("id 列表不能为空");
        }
        employeeMapper.batchDisable(ids);
    }



}
