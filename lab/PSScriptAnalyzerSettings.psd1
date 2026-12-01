@{
    # Static analysis settings for everything under lab/.
    Severity     = @('ParseError', 'Error', 'Warning')
    ExcludeRules = @(
        # Lab scripts print progress for the operator on purpose.
        'PSAvoidUsingWriteHost'
    )
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('7.0')
        }
    }
}
