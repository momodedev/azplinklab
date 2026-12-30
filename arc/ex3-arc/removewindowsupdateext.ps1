foreach ($m in 'LAB-W16-01','LAB-W16-02','LAB-W16-03') {
    az connectedmachine extension delete -g rg-infra-winmig-apac-v-chengzhiz-poc --machine-name $m -n WindowsOsUpdateExtension --yes
    az connectedmachine extension delete -g rg-infra-winmig-apac-v-chengzhiz-poc --machine-name $m -n WindowsPatchExtension --yes
}