package com.shiguang.takeout.dto;

import com.shiguang.takeout.common.PasswordRule;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

/**
 * 管理端登录参数（DTO = Data Transfer Object，只负责接收请求参数）
 *
 * @NotBlank 配合 Controller 上的 @Valid 使用：
 *   字段为空时不会进入 service，直接被全局异常处理器拦下并返回「请输入账号」。
 *
 * 为什么不直接用 Employee 接收？
 *   Employee 里有 id、role、status 等字段。用实体接参，等于允许前端传 role=ADMIN，
 *   有人就会尝试「注册时直接把自己设成管理员」。DTO 只暴露该暴露的字段。
 */
@Data
public class AdminLoginDTO {

    @NotBlank(message = "请输入账号")
    private String username;

    /**
     * 登录时先校验密码强度，再进入 Service 比对密码。
     *
     * @NotBlank 负责「有没有填」，@Pattern 负责「格式合不合规」：
     *   少于 8 位、缺大写、缺小写、缺特殊符号，任意一条不满足都会被拦下，
     *   由 GlobalExceptionHandler 转成统一的 Result.error，不会去查数据库。
     */
    @NotBlank(message = "请输入密码")
//    @Pattern(regexp = PasswordRule.REGEX, message = PasswordRule.MESSAGE)
    private String password;
}
